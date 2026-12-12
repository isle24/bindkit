"""SSH session tests use a real local shell/PTY behind a synthetic SSH transport."""
import base64
import errno
import fcntl
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import pty
import re
import select
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import termios
import threading
import time
import unittest
from unittest.mock import patch

from test_password_transport import IsolatedHome, ROOT, paramiko
from bindkit_sessions import SessionError


class SSHTerminalTests(IsolatedHome):
    def setUp(self):
        super().setUp()
        for key in ('BINDKIT_AGENT_ID', 'CODEX_THREAD_ID', 'CLAUDE_CODE_SESSION_ID'):
            os.environ.pop(key, None)
        directory = self.home / 'bin'
        directory.mkdir()
        self.transport_log = self.home / 'ssh-invocations'
        wrapper = directory / 'ssh'
        wrapper.write_text(
            '#!' + sys.executable + '\n'
            'import json,os,sys\n'
            'with open(os.environ["FIXTURE_SSH_LOG"],"a") as log: log.write(json.dumps(sys.argv[1:])+"\\n")\n'
            'remote=sys.argv[-1].replace("/proc/self/status", chr(34)+"$FIXTURE_PROC_STATUS"+chr(34))\n'
            'remote=remote.replace("EUID == 0", "FIXTURE_UID == 0")\n'
            'os.execv("/bin/sh", ["/bin/sh", "-c", remote])\n')
        # The ordinary shell isolation check uses the Linux setpriv utility.
        # This shim runs the same shell locally without requesting any privilege.
        (directory / 'setpriv').write_text('#!/bin/sh\n[ "$1" = --no-new-privs ] && shift\n[ "$1" = -- ] && shift\nexec "$@"\n')
        (directory / 'id').write_text('#!/bin/sh\nif [ "$*" = "-u -- root" ]; then echo 0; '
                                      'elif [ "$1" = -u ]; then echo "${FIXTURE_UID:-1001}"; else exec /usr/bin/id "$@"; fi\n')
        (directory / 'sudo').write_text(
            '#!/bin/sh\nif [ "$1" = -i ]; then\n'
            '  before=$(stty -g); stty -echo; printf "fixture password: "; IFS= read -r ignored; unset ignored\n'
            '  stty "$before"; printf "\\n"; export FIXTURE_LEVEL=inside; exec /bin/sh -i\nfi\n'
            'if [ "$1" != -S ]; then exec "$@"; fi\n'
            'while [ "$#" -gt 0 ] && [ "$1" != -- ]; do\n'
            '  if [ "$1" = -i ]; then export FIXTURE_LEVEL=root FIXTURE_UID="${FIXTURE_ROOT_UID:-0}"; fi\n'
            '  shift\ndone\nshift\nexec "$@"\n')
        (directory / 'fixture-login').write_text('#!/bin/sh\nunset ENV; exec /bin/sh -i\n')
        for path in directory.iterdir():
            path.chmod(0o700)
        self.kernel_status = self.home / 'fixture-process-status'
        self.kernel_status.write_text('NoNewPrivs:\t1\n')
        os.environ.update(PATH=str(directory) + os.pathsep + os.environ['PATH'],
                          FIXTURE_SSH_LOG=str(self.transport_log), FIXTURE_PROC_STATUS=str(self.kernel_status),
                          SHELL=str(directory / 'fixture-login'))
        key = self.home / 'synthetic-key'
        key.write_text('fixture')
        self.server = dict(id='fixture-id', revision=1, host='fixture.invalid', user='operator',
                           port=22, key=str(key), installed=True, verification_status='verified')
        self.ssh.save_state({'servers': {'demo': self.server}})
        loader = importlib.machinery.SourceFileLoader('terminal_test_policy', str(ROOT / 'bindconsole/bindkit_policy.py'))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        self.policy = importlib.util.module_from_spec(spec)
        loader.exec_module(self.policy)
        self.ssh._POLICY_MODULE = self.policy
        self.policy.write_policy('ssh', {'version': 1, 'defaults': {'sudo': 'ask'}})
        self.output = bytearray()

    def terminal(self, mode='agent', identifier='session-one'):
        self.assertTrue(hasattr(self.ssh, 'open_terminal'), 'sshbind must expose the SSH worker factory')
        terminal = self.ssh.open_terminal('demo', mode, {'session_id': identifier},
                                          lambda data: self.output.extend(data.encode() if isinstance(data, str) else data))
        self.addCleanup(terminal.close)
        return terminal

    def execute(self, terminal, command, **payload):
        return terminal.handle('exec', dict(command=command, timeout=5, **payload))

    def test_literal_http_read_in_verified_ordinary_shell(self):
        terminal = self.terminal()
        terminal.handle('open', {})
        terminal.login_uid, terminal.persistent_shell = 1001, True
        with patch.object(terminal, 'run_shell', return_value=(0, 'fixture response', '')) as run:
            for command in ('pwd', 'id', 'uptime'):
                self.assertEqual(self.execute(terminal, command)['exit_code'], 0)
                self.assertEqual(run.call_args.args[0], command)
            url = 'https://fixture.invalid/sudo/status'
            cases = (
                ('curl ' + url, [], url),
                ("curl -fsSI 'http://fixture.invalid:8080/sudo/status'",
                 ['-fsSI'], 'http://fixture.invalid:8080/sudo/status'),
                ('curl -X GET ' + url, [], url),
                ('curl -s --request GET --fail ' + url, ['-s', '--fail'], url),
                ('curl -X HEAD ' + url, ['--head'], url),
                ('curl --request HEAD -S ' + url, ['-S', '--head'], url),
                ('curl -I -X HEAD ' + url, ['-I'], url),
            )
            for command, options, url in cases:
                with self.subTest(command=command):
                    result = self.execute(terminal, command)
                    self.assertEqual((result['command'], result['stdout']), (command, 'fixture response'))
                    self.assertEqual(shlex.split(run.call_args.args[0]), [
                        '/usr/bin/env', '-i', 'PATH=/usr/bin:/bin', 'curl', '-q', *options, '--', url])
        self.assertEqual(self.policy.list_approvals('ssh'), [])

    def test_literal_http_read_never_exempts_root_or_an_explicit_switch(self):
        terminal = self.terminal()
        terminal.handle('open', {})
        command = 'curl https://fixture.invalid/sudo/status'
        with patch.object(terminal, 'run_shell') as run, \
                patch.object(self.ssh, '_run_connection', return_value=(0, '0\n', '')):
            for uid, persistent, options in ((0, False, {}), (1001, True, {'as_user': 'root'})):
                with self.subTest(uid=uid):
                    terminal.login_uid, terminal.persistent_shell = uid, persistent
                    with self.assertRaises(SessionError) as blocked:
                        self.execute(terminal, command, **options)
                    self.assertIn(blocked.exception.code, ('APPROVAL_REQUIRED', 'UNSUPPORTED_PRIVILEGE'))
            run.assert_not_called()

    def test_only_a_single_literal_http_read_qualifies(self):
        self.policy.write_policy('ssh', {'version': 1, 'defaults': {'sudo': 'deny'}})
        terminal = self.terminal()
        terminal.handle('open', {})
        terminal.login_uid, terminal.persistent_shell = 1001, True
        url = 'https://fixture.invalid/sudo/status'
        commands = (
            'sudo curl ' + url, 'curl ' + url + ' | cat', 'curl ' + url + '; id',
            'curl ' + url + ' > response', 'curl ' + url + '/$(id)', 'curl ' + url + '\nwhoami',
            'curl ' + url + '?v=1&id=2', "curl '" + url + "?token=fixture'", 'curl ' + url + '/{1,2}',
            'curl ' + url + ' ' + url, 'curl ' + url + '/passwords', 'curl ' + url + '/%61',
            'curl ' + url + '/../next',
            'curl --data sample ' + url, 'curl -T sample ' + url, 'curl -o sample ' + url,
            'curl --proxy http://proxy.invalid ' + url, 'curl -u sample ' + url,
            'curl -K sample ' + url, 'curl -L ' + url, 'curl file:///sudo/status',
            'curl https://sample:sample@fixture.invalid/sudo/status',
            'curl -X POST ' + url, 'curl --request OPTIONS ' + url,
            'curl -fsSI -X GET ' + url, 'curl --request GET --head ' + url,
            'curl -X GET --request HEAD ' + url, 'curl --request GET -X GET ' + url,
            'curl -X GET --data sample ' + url, 'curl -XGET ' + url, 'curl --request=HEAD ' + url,
        )
        with patch.object(terminal, 'run_shell', return_value=(0, '', '')) as run, \
                patch.object(self.ssh, '_run_connection', return_value=(0, '0\n', '')):
            for command in commands:
                with self.subTest(command=command):
                    with self.assertRaises(SessionError) as blocked:
                        self.execute(terminal, command)
                    self.assertIn(blocked.exception.code, ('SUDO_DENIED', 'UNSUPPORTED_PRIVILEGE'))
            with self.assertRaises(SessionError) as blocked:
                self.execute(terminal, 'curl ' + url, stdin=base64.b64encode(b'fixture').decode())
            self.assertIn(blocked.exception.code, ('SUDO_DENIED', 'UNSUPPORTED_PRIVILEGE'))
            run.assert_not_called()

    def test_real_ordinary_shell_retains_cwd_environment_and_distinct_streams(self):
        terminal = self.terminal()
        terminal.handle('open', {})
        self.assertEqual(self.execute(terminal, 'cd "$HOME" && export BK_TEST=kept')['exit_code'], 0)
        result = self.execute(terminal, 'printf "%s|%s" "$PWD" "$BK_TEST"; printf trouble >&2; (exit 7)')
        self.assertEqual((result['stdout'], result['stderr'], result['exit_code']),
                         (str(self.home) + '|kept', 'trouble', 7))
        self.assertEqual(self.execute(terminal, 'echo "$?"')['stdout'], '7\n')
        result = self.execute(terminal, 'wc -c; pwd', stdin=base64.b64encode(b'\xff\x00' * 10001).decode())
        self.assertEqual(result['stdout'].split(), ['20002', str(self.home)])
        self.assertEqual(len(self.transport_log.read_text().splitlines()), 1)

    def test_root_login_uses_checked_oneshot_and_never_keeps_a_root_shell(self):
        os.environ['FIXTURE_UID'] = '0'
        terminal = self.terminal()
        terminal.handle('open', {})
        # A harmless, already-root login command can use a fresh checked transport.
        self.policy.write_policy('ssh', {'version': 1, 'defaults': {'sudo': 'allow'}})
        terminal = self.terminal(identifier='root-oneshot')
        terminal.handle('open', {})
        result = self.execute(terminal, 'printf done')
        self.assertEqual(result['stdout'], 'done')
        self.assertIs(result['persistent_shell'], False)

    def test_shell_requires_the_kernel_no_new_privileges_flag(self):
        self.kernel_status.write_text('NoNewPrivs:\t0\n')
        terminal = self.terminal()
        result = self.execute(terminal, 'printf ordinary')
        self.assertEqual(result['stdout'], 'ordinary')
        self.assertIs(result['persistent_shell'], False)

    def test_key_rebind_verifies_both_credentials_without_an_existing_ssh_master(self):
        with patch.object(self.ssh, 'run_ssh', side_effect=[(0, 'SSHBIND_ADDED\n', ''), (0, 'SSHBIND_OK\n', '')]) as run:
            auth = self.ssh.make_auth('password', password='fixture-only')
            self.assertTrue(self.ssh.install_pubkey('fixture.invalid', 'operator', 22, auth, 'fixture-public')[0])
            self.assertTrue(self.ssh.test_connection('fixture.invalid', 'operator', 22, self.server['key'])[0])
        for call in run.call_args_list:
            self.assertIn('ControlPath=none', call.args[0])

    def test_live_agent_needs_approval_for_privileged_exec_with_no_saved_policy(self):
        Path(self.policy.tool_paths('ssh')['policy']).unlink()
        terminal = self.terminal()
        with self.assertRaises(Exception) as pending:
            self.execute(terminal, 'id', as_user='root')
        self.assertEqual(pending.exception.code, 'APPROVAL_REQUIRED')
        self.assertEqual(self.policy.get_approval('ssh', pending.exception.details['request_id'])['status'], 'pending')

    @unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid() != 0 and shutil.which('setpriv'),
                         'native unprivileged Linux with util-linux setpriv required')
    def test_native_linux_kernel_flag_and_cwd_persist_in_the_same_shell(self):
        directory = self.home / 'bin'
        for name in ('id', 'setpriv'):
            (directory / name).unlink()
        (directory / 'ssh').write_text('#!' + sys.executable + '\nimport os,sys\nos.execv("/bin/sh", ["/bin/sh","-c",sys.argv[-1]])\n')
        terminal = self.terminal()
        one = self.execute(terminal, 'cd "$HOME" && echo "$$"')
        two = self.execute(terminal, 'echo "$$"; pwd; awk \'/^NoNewPrivs:/ {print $2}\' /proc/self/status')
        self.assertTrue(one['persistent_shell'] and two['persistent_shell'])
        self.assertEqual(two['stdout'].splitlines(), [one['stdout'].strip(), str(self.home), '1'])

    def test_agent_shell_has_no_raw_input_and_never_executes_after_connection_changed(self):
        terminal = self.terminal()
        terminal.handle('open', {})
        with self.assertRaises(Exception) as wrong_mode:
            terminal.handle('input', {'data': base64.b64encode(b'id\n').decode()})
        self.assertEqual(wrong_mode.exception.code, 'AUTHZ_DENIED')
        self.execute(terminal, 'printf normal')
        self.ssh.save_state({'servers': {'demo': dict(self.server, revision=2)}})
        with self.assertRaises(Exception) as changed:
            self.execute(terminal, 'touch "$HOME/stale-command"')
        self.assertEqual(changed.exception.code, 'CONNECTION_CHANGED')
        self.assertFalse((self.home / 'stale-command').exists())
        self.assertTrue(terminal.closed)

    def test_agent_output_is_live_and_redacted_even_when_split(self):
        terminal = self.terminal()
        terminal.handle('open', {})
        gate = self.home / 'continue'
        finished = []
        def run():
            command = ('printf "phase 1\\n"; while [ ! -f "$HOME/continue" ]; do sleep .02; done; '
                       'printf "token="; sleep .05; printf "%s\\n" value-from-output')
            finished.append(self.execute(terminal, command))
        thread = threading.Thread(target=run)
        thread.start()
        try:
            self._wait_for(b'phase 1\n')
            self.assertFalse(finished)
        finally:
            gate.touch()
            thread.join(5)
        self.assertEqual(finished[0]['stdout'], 'phase 1\ntoken=value-from-output\n')
        self.assertNotIn(b'token=value-from-output', self.output)
        self.assertIn(b'token=***', self.output)

    def test_partial_output_timeout_never_replays_command(self):
        terminal = self.terminal()
        terminal.handle('open', {})
        self.execute(terminal, 'true')
        result = terminal.handle('exec', {'command': 'echo once >> "$HOME/count"; sleep 3', 'timeout': 0.4})
        self.assertEqual(result['exit_code'], 124)
        self.assertEqual((self.home / 'count').read_text(), 'once\n')
        self.assertTrue(terminal.closed)

    def test_private_key_spanning_output_reads_never_exposes_its_body(self):
        terminal = self.terminal()
        command = ('printf "%s\\n" "-----BEGIN SYNTHETIC PRIVATE KEY-----"; sleep .04; '
                   'printf "%s\\n" "$FIXTURE_PRIVATE_BODY"; sleep .04; '
                   'printf "%s\\n" "-----END SYNTHETIC PRIVATE KEY-----"')
        os.environ['FIXTURE_PRIVATE_BODY'] = 'synthetic-hidden-private-body'
        result = self.execute(terminal, command)
        self.assertIn(os.environ['FIXTURE_PRIVATE_BODY'], result['stdout'])
        self.assertNotIn(os.environ['FIXTURE_PRIVATE_BODY'].encode(), self.output)

    def test_shell_tracing_does_not_record_the_stdin_transport(self):
        terminal = self.terminal()
        self.execute(terminal, 'set -xv')
        blob = b'synthetic-private-input'
        encoded = base64.b64encode(blob).decode()
        result = self.execute(terminal, 'wc -c', stdin=encoded)
        self.assertEqual(result['stdout'].strip(), str(len(blob)))
        self.assertNotIn(encoded, result['stderr'])
        self.assertNotIn(encoded.encode(), self.output)

    def test_cli_agent_identity_reuses_worker_and_close_finishes_recording(self):
        env = dict(os.environ, BINDKIT_AGENT_ID='fixture-agent')
        def cli(*args):
            result = subprocess.run([sys.executable, str(ROOT / 'sshbind/sshbind'), *args],
                                    env=env, capture_output=True, text=True, timeout=12)
            return result.returncode, json.loads(result.stdout)
        self.addCleanup(cli, 'session', 'close', '--json', 'demo')
        rc, first = cli('exec', '--json', 'demo', 'export BK_PERSIST=from-first')
        self.assertEqual(rc, 0)
        rc, second = cli('exec', '--json', 'demo', 'printf %s "$BK_PERSIST"')
        self.assertEqual((rc, second['stdout']), (0, 'from-first'))
        self.assertEqual(first['session_id'], second['session_id'])
        self.assertEqual(cli('session', 'close', '--json', 'demo'), (0, {'closed': 1}))
        record = self.home / '.bindconsole/terminals' / (first['session_id'] + '.tty')
        self.assertIn(b'from-first', record.read_bytes())

    def test_waiting_ssh_cli_runs_one_human_approved_batch_in_the_original_session(self):
        cli = [sys.executable, str(ROOT / 'sshbind/sshbind')]
        env = dict(os.environ, BINDKIT_AGENT_ID='fixture-waiting-agent')
        self.addCleanup(subprocess.run, cli + ['session', 'close', '--json', 'demo'],
                        env=env, capture_output=True, timeout=6)
        ordinary = subprocess.run(cli + ['exec', '--json', 'demo', 'export WAIT_CONTEXT=kept'],
                                  env=env, capture_output=True, text=True, timeout=6, check=True)
        sid = json.loads(ordinary.stdout)['session_id']
        steps = ['echo first >> "$HOME/completed-steps"', 'echo second >> "$HOME/completed-steps"']
        immediate = subprocess.run(cli + ['exec', '--json', '--as-user', 'root', '--batch', 'demo', *steps],
                                   env=env, capture_output=True, text=True, timeout=6)
        ask = json.loads(immediate.stdout)
        self.assertEqual((immediate.returncode, ask.get('session_id')), (6, sid))
        self.assertIn('/ssh/#/terminals?session=' + sid, ask['error']['hint'])
        command = cli + ['exec', '--json', '--wait-approval', '6', '--as-user', 'root', '--batch', 'demo', *steps]
        with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            self.assertTrue(select.select([proc.stderr], [], [], 5)[0])
            message = proc.stderr.readline()
            self.assertIn('/ssh/#/terminals?session=' + sid, message)
            rid = re.search(r'\bapr_[A-Za-z0-9_]+', message).group()
            self.assertEqual(rid, ask['error']['request_id'])
            record = self.policy.get_approval('ssh', rid)
            self.assertTrue(all(step.split()[1] in record['target'] for step in steps))
            self.assertFalse((self.home / 'completed-steps').exists())
            self.assertFalse(select.select([proc.stdout], [], [], 0)[0])
            self.policy.approve('ssh', rid, decided_by='web', consumes=7)
            stdout, stderr = proc.communicate(timeout=8)
        reply = json.loads(stdout)
        self.assertEqual(proc.returncode, 0, (reply, stderr))
        self.assertEqual((reply['session_id'], reply['target_user'], reply['persistent_shell']), (sid, 'root', False))
        self.assertEqual((self.home / 'completed-steps').read_text(), 'first\nsecond\n')
        self.assertEqual(self.policy.get_approval('ssh', rid)['status'], 'consumed')
        after = subprocess.run(cli + ['exec', '--json', 'demo', 'printf %s "$WAIT_CONTEXT"'],
                               env=env, capture_output=True, text=True, timeout=6, check=True)
        self.assertEqual(json.loads(after.stdout)['stdout'], 'kept')

    def test_waited_ssh_keeps_unknown_transport_result_and_does_not_replay(self):
        wrapper = self.home / 'bin/ssh'
        wrapper.write_text(wrapper.read_text().replace('os.execv(', '''
if remote.startswith('sudo -S '):
    with open(os.path.join(os.environ['HOME'], 'transport-attempts'), 'a') as log:
        print('started transport', file=log)
    sys.exit(255)
os.execv('''))
        cli = [sys.executable, str(ROOT / 'sshbind/sshbind')]
        env = dict(os.environ, BINDKIT_AGENT_ID='fixture-lost-response')
        self.addCleanup(subprocess.run, cli + ['session', 'close', '--json', 'demo'],
                        env=env, capture_output=True, timeout=6)
        cmd = cli + ['exec', '--json', '--wait-approval', '6', '--as-user', 'root', 'demo', 'printf ordinary']
        with subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            self.assertTrue(select.select([proc.stderr], [], [], 5)[0])
            message = proc.stderr.readline()
            self.assertIn('/ssh/#/terminals?session=', message)
            request_id = re.search(r'\bapr_[A-Za-z0-9_]+', message).group()
            self.policy.approve('ssh', request_id, decided_by='web')
            stdout, _ = proc.communicate(timeout=8)
        result = json.loads(stdout)
        self.assertEqual((proc.returncode, result['error']['code'], result['started']),
                         (255, 'EXECUTION_STATE_UNKNOWN', None))
        self.assertEqual((self.home / 'transport-attempts').read_text().splitlines(), ['started transport'])
        self.assertEqual(self.policy.get_approval('ssh', request_id)['status'], 'consumed')

    def test_batch_approval_shows_every_command_and_does_not_authorize_changes_or_stdin(self):
        terminal = self.terminal()
        terminal.handle('open', {})
        long_command = 'printf "%s\\n" ' + shlex.quote('x' * 515)
        steps = [long_command, 'pwd', 'printf approved-end']
        def batch(commands, **extra):
            return terminal.handle('exec', dict(command='', batch=commands, as_user='root', timeout=5, **extra))
        with self.assertRaises(Exception) as first:
            batch(steps)
        self.assertEqual(first.exception.code, 'APPROVAL_REQUIRED')
        request = first.exception.details['request_id']
        self.assertEqual(first.exception.details['ai_review_reason'], 'review_disabled')
        self.assertIn(request.encode(), self.output)
        self.assertIn('待审批，尚未执行'.encode(), self.output)
        self.assertIn(b'printf approved-end', self.output)
        row = self.policy.get_approval('ssh', request)
        self.assertIn('approved-end', row['target'])
        self.assertFalse((self.home / 'run').exists())
        with self.assertRaises(ValueError):
            self.policy.approve('ssh', request, decided_by='ai')
        self.assertEqual(self.policy.approve('ssh', request, consumes=4, decided_by='web')['consumes_left'], 1)
        other = self.terminal(identifier='different-agent-session')
        with self.assertRaises(Exception) as unrelated:
            other.handle('exec', dict(command='', batch=steps, as_user='root', timeout=5))
        self.assertNotEqual(unrelated.exception.details['request_id'], request)
        with self.assertRaises(Exception) as amended:
            batch([*steps[:2], 'printf changed'])
        self.assertNotEqual(amended.exception.details['request_id'], request)
        with self.assertRaises(Exception):
            batch(steps, stdin=base64.b64encode(b'more').decode())
        result = batch(steps)
        self.assertEqual(result['exit_code'], 0)
        self.assertTrue(result['stdout'].endswith('approved-end'))
        self.assertEqual(self.policy.get_approval('ssh', request)['status'], 'consumed')
        self.assertTrue(any('approved-end' in (item['target'] or '') for item in self.policy.read_audit('ssh')
                            if item['action'] == 'sudo_batch' and item['decision'] == 'reserve'))
        self.assertIn(b'approved-end', self.output)
        self.assertNotIn(b'BINDKIT_STARTED_', self.output)

    def test_raw_web_terminal_gate_is_per_session_and_input_uses_a_real_pty(self):
        terminal = self.terminal('web')
        with self.assertRaises(Exception) as pending:
            terminal.handle('open', {})
        self.assertEqual(pending.exception.code, 'APPROVAL_REQUIRED')
        self.assertEqual(pending.exception.details['ai_review_reason'], 'terminal_open')
        self.assertFalse(self.transport_log.exists())
        self.assertEqual(self.policy.approve('ssh', pending.exception.details['request_id'], consumes=4)['consumes_left'], 1)
        another = self.terminal('web', 'other-session')
        with self.assertRaises(Exception) as separate:
            another.handle('open', {})
        self.assertNotEqual(separate.exception.details['request_id'], pending.exception.details['request_id'])
        terminal.handle('open', {})
        self.assertIn('-tt', json.loads(self.transport_log.read_text().splitlines()[0]))
        terminal.handle('resize', {'cols': 92, 'rows': 34})
        def keys(data):
            terminal.handle('input', {'data': base64.b64encode(data).decode()})
        keys(b'stty size\n')
        self._wait_for(b'34 92')
        keys(b'stty -echo; printf "%s%s\\n" HIDDEN _READY; read -r answer; stty echo; printf "%s%s\\n" INPUT _DONE\n')
        self._wait_for(b'HIDDEN_READY')
        keys(b'synthetic-hidden-typed-value\n')
        self._wait_for(b'INPUT_DONE')
        self.assertNotIn(b'synthetic-hidden-typed-value', self.output)
        self.policy.write_policy('ssh', {'version': 1, 'defaults': {'sudo': 'deny'}})
        with self.assertRaises(Exception):
            keys(b'touch "$HOME/forbidden"\n')
        self.assertTrue(terminal.closed)
        self.assertFalse((self.home / 'forbidden').exists())

    def test_terminal_http_approval_opens_only_the_original_manual_session(self):
        from bindkit_console import create_server
        from bindkit_sessions import Registry
        sys.path.insert(0, str(ROOT / 'bindconsole/tests/backend'))
        from test_console import TestClient

        server = create_server('ssh', 0, handlers=self.ssh.build_console_handlers(), policy=self.policy)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        owner, other = (TestClient(server.server_address[1]) for _ in range(2))
        password = {'password': 'fixture-browser-login'}
        self.assertEqual(owner.post('/api/setup', password).status, 201)
        for client in (owner, other):
            client.csrf = client.post('/api/login', password).data['csrf_token']
        url = '/api/terminals'
        first = owner.post(url, {'alias': 'demo'})
        self.addCleanup(owner.post, '/api/logout', {})
        self.assertEqual(first.error['code'], 'APPROVAL_REQUIRED', first.text)
        self.assertIn('session_id', first.error)
        sid, rid = first.error['session_id'], first.error['request_id']
        endpoint = url + '/' + sid + '/approvals'
        self.assertEqual(self.policy.get_approval('ssh', rid)['session_id'], sid)
        self.assertEqual(owner.get(endpoint).data['approvals'][0]['id'], rid)
        self.assertTrue(owner.get(endpoint).data['approvals'][0]['can_resume'])
        self.assertFalse(other.get(endpoint).data['approvals'][0]['can_resume'])
        wrong_sid = other.post(url, {'alias': 'demo'}).error['session_id']
        wrong = other.post(url + '/' + wrong_sid + '/approvals/' + rid + '/approve', {'resume': True})
        self.assertEqual(wrong.status, 404, wrong.text)
        self.assertEqual(owner.post(endpoint + '/' + rid + '/approve', {'resume': True}, csrf=None).status, 403)
        self.assertFalse(self.transport_log.exists())
        decision = owner.post(endpoint + '/' + rid + '/approve', {'resume': True})
        self.assertEqual(decision.status, 200, decision.text)
        self.assertTrue(decision.data['resumed'])
        self.assertEqual(self.policy.get_approval('ssh', rid)['status'], 'consumed')
        self.assertEqual(Registry().get('ssh', sid)['state'], 'open')
        self.assertEqual(owner.post(endpoint + '/' + rid + '/approve', {'resume': True}).status, 409)
        self.assertEqual(len(self.transport_log.read_text().splitlines()), 1)

        # A v1.4.0 worker has the structured, digest-bound SSH target and the original open RPC.
        legacy = other.get(url + '/' + wrong_sid + '/approvals').data['approvals'][0]
        ap = self.policy.get_approval('ssh', legacy['id'])
        del ap['session_id']
        self.policy._save_approval('ssh', ap)
        approved = self.policy.approve('ssh', ap['id'])
        with patch.object(Registry, 'supports_approval_resume', return_value=False):
            self.policy._save_approval('ssh', dict(approved, expires_at='unparseable'))
            self.assertEqual(other.get(url + '/' + wrong_sid + '/approvals').data['approvals'], [])
            self.assertEqual(other.post(url + '/' + wrong_sid + '/open', {'request_id': ap['id']}).status, 409)
            self.assertEqual(len(self.transport_log.read_text().splitlines()), 1)
            self.policy._save_approval('ssh', approved)
            listed = other.get(url + '/' + wrong_sid + '/approvals').data['approvals']
            self.assertEqual([(a['id'], a['status'], a['can_resume']) for a in listed],
                             [(ap['id'], 'approved', True)])
            reopened = other.post(url + '/' + wrong_sid + '/open', {'request_id': ap['id']})
        self.assertEqual(reopened.status, 200, reopened.text)
        self.assertTrue(reopened.data['resumed'])
        self.assertEqual(self.policy.get_approval('ssh', ap['id'])['status'], 'consumed')
        for client, session_id in ((owner, sid), (other, wrong_sid)):
            self.assertEqual(client.post(url + '/' + session_id + '/close', {}).status, 200)

    def test_agent_root_is_scoped_to_approved_shell_and_fixed_deadline(self):
        terminal = self.terminal()
        with self.assertRaises(SessionError) as request:
            self.execute(terminal, 'sudo -i')
        self.assertEqual(request.exception.code, 'APPROVAL_REQUIRED')
        self.assertFalse(self.transport_log.exists())
        rid = request.exception.details['request_id']
        self.policy.approve_agent_root(rid, 5)
        self.execute(terminal, 'sudo -i')
        self.assertEqual(self.execute(terminal, 'id -u')['stdout'], '0\n')
        other = self.terminal(identifier='other')
        self.assertEqual(self.execute(other, 'id -u')['stdout'], '1001\n')
        batch = self.execute(terminal, '', batch=['echo first', 'false', 'echo skipped'], as_user='root')
        self.assertEqual((batch['exit_code'], batch['stdout']), (1, 'first\n'))
        self.assertEqual(self.execute(terminal, 'cat', stdin='aW5wdXQ=')['stdout'], 'input')
        with self.policy.manual_session_authorization('ssh', 'demo', terminal.sid, owner_scope='web'):
            self.assertEqual(self.execute(terminal, 'id -u')['stdout'], '1001\n')
        with patch('time.time', return_value=time.time() + 301):
            self.assertTrue(terminal.check_alive())
            self.assertEqual(self.execute(terminal, 'id -u')['stdout'], '1001\n')
        with self.assertRaises(SessionError) as again:
            self.execute(terminal, 'sudo -i')
        self.assertNotEqual(again.exception.details['request_id'], rid)

    def test_root_login_checks_remote_identity_before_sending_any_command(self):
        os.environ['FIXTURE_ROOT_UID'] = '1001'
        terminal = self.terminal()
        with self.assertRaises(SessionError) as request:
            self.execute(terminal, 'sudo -i')
        self.assertEqual(request.exception.code, 'APPROVAL_REQUIRED')
        self.policy.approve_agent_root(request.exception.details['request_id'], 5)
        self.assertFalse(self.execute(terminal, 'sudo -i')['started'])
        self.assertEqual(self.execute(terminal, 'id -u')['stdout'], '1001\n')

    def test_critical_removal_needs_a_separate_human_decision_inside_agent_root(self):
        terminal = self.terminal()
        with self.assertRaises(SessionError) as login:
            self.execute(terminal, 'sudo -i')
        self.policy.approve_agent_root(login.exception.details['request_id'], 5)
        self.execute(terminal, 'sudo -i')
        cmd = 'rm -rf /srv/fixture-site'
        with patch.object(terminal.root_shell, 'run_shell', return_value=(0, 'simulated', '')) as run:
            with self.policy.terminal_approval_request(waiting=True), self.assertRaises(SessionError) as request:
                self.execute(terminal, cmd)
            run.assert_not_called()
            rid = request.exception.details['request_id']
            self.assertEqual(request.exception.details['ai_review_reason'], 'critical_operation')
            self.policy.approve('ssh', rid, consumes=4)
            with self.policy.terminal_approval_request(waiting=True, expected=rid):
                self.assertEqual(self.execute(terminal,cmd)['stdout'],'simulated')
            run.assert_called_once()
            with self.assertRaises(SessionError):
                self.execute(terminal,cmd)
            self.assertEqual(run.call_count, 1)
        self.assertEqual(self.execute(terminal, 'id -u')['stdout'],'0\n')
        script = base64.b64encode(b'rm -rf /srv/example').decode()
        with patch.object(terminal.root_shell,'run_shell',return_value=(0,'simulated','')) as run:
            with self.assertRaises(SessionError) as pending:
                self.execute(terminal,'bash -s',stdin=script)
            self.assertEqual(pending.exception.details['ai_review_reason'],'critical_operation')
            run.assert_not_called()

    def test_plain_important_directory_removal_does_not_inherit_sudo_allow(self):
        self.policy.write_policy('ssh', {'version': 1, 'defaults': {'sudo': 'allow'}})
        terminal = self.terminal()
        terminal.handle('open', {})
        terminal.login_uid, terminal.persistent_shell = 1001, True
        with patch.object(terminal, 'run_shell', return_value=(0, '', '')) as run:
            with self.assertRaises(SessionError) as request:
                self.execute(terminal, 'rm -rf /home/operator/project')
            self.assertEqual(request.exception.details['ai_review_reason'], 'critical_operation')
            run.assert_not_called()
        self.assertEqual(self.execute(terminal,'sudo id -u')['exit_code'],0)

    def test_sudo_login_prompt_uses_verified_credential_only_during_startup(self):
        import bindkit_vault
        import bindkit_password
        self.server['login_credential_ref'] = 'verified-login'
        self.server['login_credential_binding'] = bindkit_password.login_credential_binding(self.server)
        self.ssh.save_state({'servers': {'demo': self.server}})
        sudo = self.home / 'bin/sudo'
        sudo.write_text(sudo.read_text().replace('while [ "$#" -gt 0 ]', '''
printf '%s' "$3" >&2
IFS= read -r secret
test "$secret" = fixture-answer || exit 1
unset secret
while [ "$#" -gt 0 ]'''))
        terminal = self.terminal()
        with self.assertRaises(SessionError) as request:
            self.execute(terminal, 'sudo -i')
        rid = request.exception.details['request_id']
        self.policy.approve_agent_root(rid, 5)
        with patch.object(bindkit_vault.Vault, 'get', return_value='fixture-answer') as get:
            reply = self.execute(terminal, 'sudo -i')
            self.assertTrue(reply['authenticated'])
            result = self.execute(terminal, 'cat', stdin=base64.b64encode(b'normal input').decode())
            self.assertEqual(result['stdout'], 'normal input')
            get.assert_called_once_with('verified-login')
        for text in (self.output.decode(), json.dumps(reply), self.transport_log.read_text(),
                     json.dumps(self.policy.read_audit('ssh'))):
            self.assertNotIn('fixture-answer', text)
        self.assertNotIn(b'BINDKIT_PROMPT_', self.output)
        self.ssh.save_state({'servers': {'demo': dict(self.server, revision=2)}})
        self.assertFalse(terminal.check_alive())
        self.assertIsNone(terminal.root_shell)
        self.assertFalse(self.policy.agent_root_authorized(self.policy.get_approval('ssh', rid)))

    def test_raw_terminal_deny_and_agent_interactive_sudo_stop_before_dispatch(self):
        self.policy.write_policy('ssh', {'version': 1, 'defaults': {'sudo': 'deny'}})
        web = self.terminal('web')
        with self.assertRaises(Exception) as deny:
            web.handle('open', {})
        self.assertEqual(deny.exception.code, 'SUDO_DENIED')
        self.assertFalse(self.transport_log.exists())
        agent = self.terminal()
        agent.handle('open', {})
        with self.assertRaises(Exception) as rejected:
            self.execute(agent, 'sudo -i')
        self.assertEqual(rejected.exception.code, 'SUDO_DENIED')
        self.assertFalse(self.transport_log.exists())

    @unittest.skipUnless(paramiko and shutil.which('ssh'), 'optional Paramiko and OpenSSH required')
    def test_real_openssh_forced_pty_resize_and_repeated_hidden_sudo_prompts(self):
        # OpenSSH ignores HOME for a number of built-in path defaults. Supply all identity files explicitly.
        binary = shutil.which('ssh', path=os.defpath)
        wrapper = self.home / 'bin/ssh'
        wrapper.write_text('#!/bin/sh\nexec ' + shlex.join([binary, '-F', '/dev/null', '-o',
            'UserKnownHostsFile=' + str(self.home / 'known_hosts'), '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'IdentityAgent=none', '-o', 'LogLevel=ERROR']) + ' "$@"\n')
        client_key = paramiko.RSAKey.generate(2048)
        client_key.write_private_key_file(self.server['key'])
        os.chmod(self.server['key'], 0o600)
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(8)
        self.server.update(host='127.0.0.1', port=listener.getsockname()[1])
        self.ssh.save_state({'servers': {'demo': self.server}})
        self.policy.write_policy('ssh', {'version': 1, 'defaults': {'sudo': 'allow'}})
        requested = threading.Event()
        completed = threading.Event()
        sizes, errors = [], []
        class Fixture(paramiko.ServerInterface):
            master = None
            def check_auth_publickey(inner, username, key):
                return paramiko.AUTH_SUCCESSFUL if username == 'operator' and key == client_key else paramiko.AUTH_FAILED
            def get_allowed_auths(inner, username): return 'publickey'
            def check_channel_request(inner, kind, channel_id):
                return paramiko.OPEN_SUCCEEDED if kind == 'session' else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
            def check_channel_pty_request(inner, channel, term, width, height, *unused):
                sizes.append((width, height)); return True
            def check_channel_window_change_request(inner, channel, width, height, *unused):
                sizes.append((width, height))
                if inner.master is not None:
                    fcntl.ioctl(inner.master, termios.TIOCSWINSZ, struct.pack('HHHH', height, width, 0, 0))
                return True
            def check_channel_exec_request(inner, channel, command):
                inner.command = command; requested.set(); return True
        fixture = Fixture()
        server_key = paramiko.RSAKey.generate(2048)
        def serve():
            try:
                client, _ = listener.accept()
                with client, paramiko.Transport(client) as transport:
                    transport.add_server_key(server_key)
                    transport.start_server(server=fixture)
                    channel = transport.accept(8)
                    if channel is None or not requested.wait(8):
                        raise RuntimeError('No terminal channel')
                    master, slave = pty.openpty()
                    fixture.master = master
                    try:
                        width, height = sizes[-1]
                        fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack('HHHH', height, width, 0, 0))
                        shell = subprocess.Popen(['/bin/sh', '-c', fixture.command], stdin=slave, stdout=slave,
                                                 stderr=slave, start_new_session=True)
                    finally:
                        os.close(slave)
                    try:
                        while True:
                            ready, _, _ = select.select([master, channel], [], [], 4)
                            if not ready: break
                            if master in ready:
                                try: block = os.read(master, 32768)
                                except OSError as exc:
                                    if exc.errno != errno.EIO: raise
                                    break
                                if not block: break
                                channel.sendall(block)
                            if channel in ready:
                                block = channel.recv(32768)
                                if not block: break
                                os.write(master, block)
                        channel.send_exit_status(0)
                    finally:
                        fixture.master = None; os.close(master)
                        if shell.poll() is None: shell.terminate()
                        shell.wait(timeout=3)
            except Exception as exc:
                errors.append(exc)
            finally:
                completed.set()
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        terminal = self.terminal('web')
        try:
            terminal.handle('open', {})
        except Exception:
            completed.wait(1)
            self.fail('SSH fixture handshake failed (PTY sizes %r, command received %r, fixture errors %r)' %
                      (sizes, requested.is_set(), errors))
        terminal.handle('resize', {'cols': 94, 'rows': 33})
        def keys(data):
            terminal.handle('input', {'data': base64.b64encode(data).decode()})
        keys(b'stty size\n')
        self._wait_for(b'33 94')
        for sequence in (b'1', b'2'):
            self.output.clear()
            keys(b'sudo -i\n')
            self._wait_for(b'fixture password: ')
            keys(b'synthetic-interactive-hidden\n')
            keys(b'printf "level-%s-%s\\n" "$FIXTURE_LEVEL" ' + sequence + b'\n')
            self._wait_for(b'level-inside-' + sequence)
            keys(b'printf "%s%s\\n" second- command\nexit\n')
            self._wait_for(b'second-command')
            keys(b'printf "back-%s\\n" "${FIXTURE_LEVEL:-outside}"\n')
            self._wait_for(b'back-outside')
            self.assertNotIn(b'synthetic-interactive-hidden', self.output)
        keys(b'exit\n')
        self.assertTrue(completed.wait(5))
        self.assertFalse(errors, errors)
        self.assertIn((94, 33), sizes)

    def _wait_for(self, needle):
        deadline = time.monotonic() + 4
        while needle not in self.output and time.monotonic() < deadline:
            time.sleep(.015)
        self.assertIn(needle, self.output)


if __name__ == '__main__':
    unittest.main()
