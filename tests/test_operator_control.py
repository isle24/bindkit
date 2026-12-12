"""An authenticated browser takes one writer slot on the original CLI worker."""
import base64
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'bindconsole'))
sys.path.insert(0, str(ROOT / 'bindconsole/tests/backend'))
from bindkit_console import SESSION_COOKIE, create_server
from bindkit_sessions import Registry, SessionError
from test_console import TestClient


class OperatorControl(unittest.TestCase):
    def console(self, tool):
        if tool == 'ssh':
            from test_ssh_terminal import SSHTerminalTests
            fixture = SSHTerminalTests()
        else:
            from test_db_sessions import DatabaseSessions
            fixture = DatabaseSessions()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        os.environ['BINDKIT_AGENT_ID'] = 'operator-fixture'
        cli = fixture.ssh if tool == 'ssh' else fixture.cli
        self.server = create_server(tool, 0, handlers=cli.build_console_handlers(), policy=fixture.policy)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.owner = TestClient(self.server.server_address[1])
        self.other = TestClient(self.server.server_address[1])
        password = {'password': 'synthetic-console-login'}
        self.assertEqual(self.owner.post('/api/setup', password).status, 201)
        for client in (self.owner, self.other):
            client.csrf = client.post('/api/login', password).data['csrf_token']
        self.registry = Registry()

        def close_workers():
            self.server.app.sessions.revoke_all()
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                rows = [r for r in self.registry.list(tool, '') if r['state'] != 'closed']
                if not rows:
                    return
                for row in rows:
                    if row['mode'] == 'agent':
                        try:
                            self.registry.request(self.registry.get(tool, row['id']), 'close', {})
                        except SessionError as exc:
                            if exc.code not in ('OPERATOR_IN_CONTROL', 'TERMINAL_CLOSED'):
                                raise
                time.sleep(.05)
            self.fail('fixture worker was not closed')

        self.addCleanup(close_workers)

    def ssh(self, command, rc=0):
        process = subprocess.run([sys.executable, str(ROOT / 'sshbind/sshbind'), 'exec', '--json', 'demo', command],
                                 capture_output=True, text=True, timeout=8)
        self.assertEqual(process.returncode, rc, process.stdout + process.stderr)
        return json.loads(process.stdout)

    def state(self, sid, client=None):
        return next(row for row in (client or self.owner).get('/api/terminals').data['sessions'] if row['id'] == sid)

    def transcript(self, path):
        return base64.b64decode(self.owner.get(path + '/output').data['data']).decode()

    def test_agent_sudo_login_waits_for_human_and_keeps_root_until_revoked(self):
        self.console('ssh')
        sid = self.ssh('export BEFORE_LOGIN=ordinary')['session_id']
        path = '/api/terminals/' + sid + '/approvals'
        request = self.ssh('sudo -i', rc=6)
        rid = request['error']['request_id']
        self.assertEqual(request['error']['ai_review_reason'], 'agent_root')
        approval, = self.owner.get(path).data['approvals']
        self.assertEqual(approval['id'], rid)
        self.assertTrue(approval['human_only'] and approval['can_grant_agent_root'])
        with self.assertRaises(ValueError):
            self.fixture.policy.approve('ssh', rid, decided_by='ai')
        approve = path + '/' + rid + '/approve'
        self.assertEqual(self.owner.post(approve, {'resume': False}).status, 400)
        for bad in (True, 0, 61, '5'):
            self.assertEqual(self.owner.post(approve, {'resume': False, 'agent_root_minutes': bad}).status, 400)
        cmd = [sys.executable, str(ROOT / 'sshbind/sshbind'), 'exec', '--json', '--wait-approval', '6', 'demo', 'sudo -i']
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            self.assertIn(rid, proc.stderr.readline())
            decision = self.owner.post(approve, {'resume': False, 'agent_root_minutes': 5})
            self.assertEqual(decision.status, 200, decision.text)
            result = json.loads(proc.communicate(timeout=8)[0])
        self.assertEqual((result['exit_code'], result['target_user'], result['session_id']), (0, 'root', sid))
        self.assertTrue(result['persistent_shell'])
        self.assertEqual(self.state(sid)['control_state'], 'available')
        self.assertEqual(decision.data['approval']['ttl_s'], 300)
        until = decision.data['approval']['expires_at']
        self.assertEqual(result['agent_root_expires_at'], until)
        self.assertEqual(self.ssh('sudo -i')['agent_root_expires_at'], until)
        first = self.ssh('cd "$HOME" && export INNER=yes && echo "$$"')
        second = self.ssh('echo "$$:$FIXTURE_LEVEL:$INNER:$BEFORE_LOGIN:$PWD"')
        self.assertEqual(second['stdout'], first['stdout'].strip() + ':root:yes::' + str(self.fixture.home) + '\n')
        self.assertEqual(second['agent_root_expires_at'], until)
        self.assertEqual(self.owner.get(path).data['approvals'][0]['status'], 'consumed')
        self.assertEqual(self.ssh('sudo id -u')['stdout'], '0\n')
        self.assertIn('[root]', self.transcript('/api/terminals/' + sid))
        revoke = path + '/' + rid + '/revoke'
        self.assertEqual(self.owner.post(revoke, {}, csrf=None).status, 403)
        self.assertEqual(self.owner.post(revoke, {}).status, 200)
        self.assertEqual(self.owner.get(path).data['approvals'], [])
        self.assertEqual(self.ssh('echo "$BEFORE_LOGIN:$INNER"')['stdout'], 'ordinary:\n')
        self.assertEqual(self.ssh('sudo id -u', rc=6)['error']['code'], 'APPROVAL_REQUIRED')

    def test_timed_root_is_an_explicit_choice_on_agent_root_commands_only(self):
        self.console('ssh')
        request = self.ssh('sudo id -u', rc=6)
        path = '/api/approvals/' + request['error']['request_id'] + '/approve'
        reply = self.owner.post(path, {'agent_root_minutes': 3})
        self.assertEqual(reply.status, 200, reply.text)
        self.assertEqual(reply.data['approval']['ttl_s'], 180)
        self.assertEqual(self.ssh('sudo id -u')['stdout'], '0\n')
        self.assertEqual(self.ssh('id -u')['stdout'], '0\n')
        self.ssh('exit')
        self.assertEqual(self.ssh('id -u')['stdout'], '1001\n')
        other = self.ssh('sudo -u other id', rc=6)['error']['request_id']
        rejected = self.owner.post('/api/approvals/' + other + '/approve', {'agent_root_minutes': 3})
        self.assertEqual(rejected.status, 400, rejected.text)
        single = self.ssh('sudo id -u', rc=6)['error']['request_id']
        self.assertEqual(self.owner.post('/api/approvals/' + single + '/approve', {'ttl_s': 300}).status, 200)
        self.ssh('sudo id -u')
        self.assertEqual(self.ssh('id -u')['stdout'], '1001\n')

    def test_revoking_busy_root_closes_its_channel_without_replaying_the_command(self):
        self.console('ssh')
        request = self.ssh('sudo -i', rc=6)
        url = '/api/terminals/' + request['session_id'] + '/approvals/' + request['error']['request_id']
        grant = {'resume': False, 'agent_root_minutes': 5}
        self.assertEqual(self.owner.post(url + '/approve', grant).status, 200)
        self.ssh('sudo -i')
        marker = self.fixture.home / 'root-command'
        with ThreadPoolExecutor() as executor:
            task = executor.submit(self.ssh, 'echo once >> "$HOME/root-command"; sleep 10', 255)
            deadline = time.monotonic() + 4
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(.05)
            self.assertEqual(self.owner.post(url + '/revoke', {}).status, 200)
            result = task.result(timeout=4)
        self.assertIsNone(result['started'])
        self.assertEqual(result['error']['code'], 'AGENT_ROOT_ENDED')
        self.assertEqual(marker.read_text(), 'once\n')
        self.assertEqual(self.ssh('id -u')['stdout'], '1001\n')

    def test_authenticated_exclusive_writer_preserves_the_original_ssh_shell(self):
        self.console('ssh')
        sid = self.ssh('cd "$HOME" && export BK_FROM_AGENT=agent')['session_id']
        path = '/api/terminals/' + sid
        self.assertEqual(self.state(sid).get('control_state'), 'available')
        self.assertFalse(self.state(sid)['writable'])
        take = {'action': 'take', 'minutes': 10}
        anon = TestClient(self.server.server_address[1])
        self.assertEqual(anon.post(path + '/control', take).status, 401)
        self.assertEqual(self.owner.post(path + '/control', take, csrf=None).status, 403)
        self.assertEqual(self.owner.post(path + '/control', dict(take, minutes=0)).status, 400)
        self.assertEqual(self.owner.post(path + '/operator', {'command': 'pwd'}).status, 403)
        taken = self.owner.post(path + '/control', take)
        self.assertEqual(taken.status, 200, taken.text)
        self.assertEqual((self.state(sid)['control_state'], self.state(sid)['control_mode']), ('mine', 'policy'))
        self.assertAlmostEqual(self.state(sid)['control_expires_at'], time.time() + 600, delta=3)
        self.assertEqual(self.state(sid, self.other)['control_state'], 'other')
        self.assertEqual(self.other.post(path + '/control', take).status, 409)
        self.assertEqual(self.other.post(path + '/operator', {'command': 'pwd'}).status, 403)
        self.assertEqual(self.owner.post(path + '/operator', {'command': 'pwd', 'stdin': 'YQ=='}).status, 400)
        self.assertEqual(self.owner.post(path + '/input', {'data': 'YQ=='}).status, 403)
        row = self.registry.get('ssh', sid)
        with self.assertRaises(SessionError) as forged:
            self.registry.request(row, 'operator', {'command': 'pwd'}, web_nonce=self.owner.csrf)
        self.assertIn(forged.exception.status, (401, 403))
        paused = self.ssh('export SHOULD_NOT_REPLAY=yes', rc=1)
        self.assertEqual(paused['error']['code'], 'OPERATOR_IN_CONTROL')
        reply = self.owner.post(path + '/operator', {'command': 'export BK_FROM_HUMAN="$BK_FROM_AGENT:$PWD"'})
        self.assertEqual(reply.status, 200, reply.text)
        self.assertEqual(reply.data['session_id'], sid)
        self.assertEqual(self.other.post(path + '/control', {'action': 'release'}).status, 403)
        self.assertEqual(self.owner.post(path + '/control', {'action': 'release'}).status, 200)
        final = self.ssh('printf %s "$BK_FROM_HUMAN|$SHOULD_NOT_REPLAY"')
        self.assertEqual((final['stdout'], final['session_id']), ('agent:' + str(self.fixture.home) + '|', sid))
        self.assertIn('BK_FROM_HUMAN', self.transcript(path))

    def test_sql_owner_can_resume_its_own_original_operation_and_transaction(self):
        self.console('db')
        f = self.fixture
        f.configure({'engine': 'sqlite', 'file': str(f.file), 'read_only': False})
        f.policy.write_policy('db', {'defaults': {'max_level': 'ddl', 'approval': {'write': True, 'ddl': False}}})
        sid = f.query('CREATE TEMP TABLE picked AS SELECT 17 AS id', '--unsafe')['session_id']
        f.query('BEGIN', '--unsafe')
        path = '/api/terminals/' + sid
        sql = 'INSERT INTO items SELECT id FROM picked'
        agent_id = f.query(sql, '--write', rc=6)['error']['request_id']
        took = self.owner.post(path + '/control', {'action': 'take', 'minutes': 3})
        self.assertEqual(took.status, 200, took.text)
        self.assertEqual(self.owner.post(path + '/operator', {'sql': sql}).error['code'], 'READONLY_BLOCKED')
        ask = self.owner.post(path + '/operator', {'sql': sql, 'write': True})
        self.assertEqual(ask.error['code'], 'APPROVAL_REQUIRED', ask.text)
        rid = ask.error['request_id']
        self.assertNotEqual(rid, agent_id)
        self.assertEqual(f.policy.get_approval('db', rid)['requester'], 'web')
        approvals = path + '/approvals'
        actionable = {a['id']: a['can_resume'] for a in self.owner.get(approvals).data['approvals']}
        self.assertEqual(actionable, {agent_id: False, rid: True})
        self.assertFalse(any(a['can_resume'] for a in self.other.get(approvals).data['approvals']))
        self.assertFalse(self.owner.post(approvals + '/' + agent_id + '/approve', {'resume': True}).data['resumed'])
        self.assertFalse(self.other.post(approvals + '/' + rid + '/approve', {'resume': True}).data['resumed'])
        self.assertEqual(self.other.post(approvals + '/' + rid + '/resume', {}).status, 409)
        self.assertTrue(self.owner.post(approvals + '/' + rid + '/resume', {}).data['resumed'])
        self.assertEqual(self.owner.post(approvals + '/' + rid + '/resume', {}).status, 409)
        self.assertEqual(self.owner.post(path + '/control', {'action': 'release'}).status, 200)
        self.assertEqual(f.query('SELECT COUNT(*) FROM items WHERE id=17')['rows'], [[1]])
        with closing(sqlite3.connect(f.file)) as separate:
            self.assertEqual(separate.execute('SELECT COUNT(*) FROM items WHERE id=17').fetchone(), (0,))
        f.query('ROLLBACK', '--unsafe')
        self.assertEqual(f.query('SELECT COUNT(*) FROM items WHERE id=17')['rows'], [[0]])

    def test_manual_window_never_transfers_database_authority_to_the_agent(self):
        self.console('db')
        f = self.fixture
        f.policy.write_policy('db', {'defaults': {'max_level': 'write', 'allowed_tables': ['items'],
                                                  'approval': {'write': True}}})
        sid = f.query('SELECT 1')['session_id']
        path = '/api/terminals/' + sid
        result = self.owner.post(path + '/control', {'action': 'take', 'minutes': 2, 'approval_mode': 'manual'})
        self.assertEqual(result.status, 200, result.text)
        self.assertEqual(self.state(sid)['control_mode'], 'manual')
        update = {'sql': 'INSERT INTO items VALUES (29)', 'write': True}
        self.assertEqual(self.owner.post(path + '/operator', update).status, 200)
        for blocked, code in (({'sql': update['sql']}, 'READONLY_BLOCKED'),
                              ({'sql': 'DELETE FROM private', 'write': True}, 'AUTHZ_DENIED'),
                              ({'sql': 'DROP TABLE items', 'unsafe': True}, 'AUTHZ_DENIED')):
            self.assertEqual(self.owner.post(path + '/operator', blocked).error['code'], code)
        self.assertEqual(self.owner.post('/api/logout', {}).status, 200)
        deadline = time.monotonic() + 4
        while self.registry.get('db', sid)['controller'] and time.monotonic() < deadline:
            time.sleep(.05)
        self.assertIsNone(self.registry.get('db', sid)['controller'])
        self.assertEqual(f.query(update['sql'], '--write', rc=6)['error']['code'], 'APPROVAL_REQUIRED')
        self.assertEqual(f.query('SELECT COUNT(*) FROM items WHERE id=29')['rows'], [[1]])

    def test_old_workers_only_offer_the_existing_view_and_approval_contracts(self):
        self.console('db')
        sid = self.fixture.query('SELECT 1')['session_id']
        path = '/api/terminals/' + sid
        self.assertEqual(self.state(sid).get('control_state'), 'available')
        with closing(self.registry.connect()) as db:
            db.execute('DELETE FROM operator_workers WHERE session_id=?', (sid,))
        for version in ('1.4.1', '1.4.0'):
            with self.subTest(version=version):
                if version == '1.4.0':
                    with closing(self.registry.connect()) as db:
                        db.execute('DELETE FROM approval_workers WHERE session_id=?', (sid,))
                self.assertEqual(self.state(sid)['control_state'], 'unavailable')
                self.assertEqual(self.owner.post(path + '/control', {'action': 'take', 'minutes': 5}).status, 409)
                self.assertEqual(self.owner.get(path + '/output').status, 200)
        self.fixture.invoke('session', 'close', '--json', 'fixture')
        self.assertEqual(self.state(sid)['control_state'], 'unavailable')

    def test_closed_reply_follows_recording_and_catalog_cleanup(self):
        from test_sessions import FIXTURE, SessionTests
        fixture = SessionTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.cli.write_text(FIXTURE + '\nimport time\nfrom bindkit_sessions import Registry\n'
            'retire = Registry.retire_socket\ndef delayed(self, row):\n    time.sleep(.2)\n    retire(self, row)\n'
            'Registry.retire_socket = delayed\n')
        sid = fixture.run_command('sample')['session_id']
        row = fixture.registry.get('ssh', sid)
        fixture.registry.request(row, 'close', {})
        self.assertFalse(Path(row['socket']).exists())
        self.assertFalse(fixture.registry.get('ssh', sid)['operator_worker'])

    def test_dead_worker_with_outstanding_takeover_can_be_retired(self):
        self.console('db')
        path = Path(tempfile.mkdtemp(dir='/tmp', prefix='bindkit-operator-test-')) / 'io'
        sid = '0' * 32
        with closing(self.registry.connect()) as catalog:
            catalog.execute('INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                            (sid, 'db', 'old', 'agent', 'old', 'old', 'open', str(path), 0, 0, 80, 24))
            catalog.execute('INSERT INTO operator_workers(session_id,owner,expires_at) VALUES (?,?,?)',
                            (sid, 'former-owner', int(time.time()) + 600))
        with self.assertRaises(SessionError) as stopped:
            self.registry.request(self.registry.get('db', sid), 'query', {'sql': 'SELECT 1'})
        self.assertEqual(stopped.exception.code, 'TERMINAL_CLOSED')
        self.assertEqual(self.registry.get('db', sid)['state'], 'closed')

    def test_real_web_pty_closes_on_manual_window_release_and_expiry(self):
        self.console('ssh')
        password = {'password': 'synthetic-console-login'}
        for action in ('release', 'expire'):
            with self.subTest(action=action):
                if action == 'expire':
                    self.server.app.sessions.ttl_s = 4
                    self.owner.csrf = self.owner.post('/api/login', password).data['csrf_token']
                pending = self.owner.post('/api/terminals', {'alias': 'demo'})
                sid, rid = pending.error['session_id'], pending.error['request_id']
                path = '/api/terminals/' + sid
                take = {'action': 'take', 'approval_mode': 'manual', 'minutes': 1}
                self.assertEqual(self.owner.post(path + '/control', take).status, 409)
                ready = self.owner.post(path + '/approvals/' + rid + '/approve', {'resume': True})
                self.assertTrue(ready.data['resumed'], ready.text)
                self.assertEqual(self.owner.post(path + '/control', take).status, 200)
                self.assertEqual(self.state(sid, self.other)['control_state'], 'unavailable')
                if action == 'release':
                    reply = self.owner.post(path + '/control', {'action': 'release'})
                    self.assertEqual(reply.data['state'], 'closed', reply.text)
                else:
                    deadline = time.monotonic() + 7
                    while time.monotonic() < deadline and self.state(sid, self.other)['state'] != 'closed':
                        time.sleep(.1)
                    self.assertEqual(self.state(sid, self.other)['state'], 'closed')

    def test_web_and_agent_database_targets_must_match_without_losing_agent_transaction(self):
        self.console('db')
        f = self.fixture
        sid = f.query('CREATE TEMP TABLE picked AS SELECT 23 AS id', '--unsafe')['session_id']
        f.query('BEGIN', '--unsafe')
        path = '/api/terminals/' + sid
        app = self.server.app
        original = app.handlers['terminal_target']
        take = {'action': 'take', 'minutes': 1}
        with self.assertRaises(SessionError) as unproved:
            self.registry.request(self.registry.get('db', sid), 'control', take,
                                  web_token=self.owner.cookies[SESSION_COOKIE], web_target={'connection_proof': 'f' * 64})
        self.assertEqual(unproved.exception.code, 'CONNECTION_CHANGED')
        app.handlers['terminal_target'] = lambda alias, key: {'usable': True, 'proof': 'f' * 64}
        self.assertEqual(self.owner.post(path + '/control', take).error['code'], 'CONNECTION_CHANGED')
        self.assertEqual(f.query('SELECT id FROM picked')['rows'], [[23]])
        app.handlers['terminal_target'] = original
        self.assertEqual(self.owner.post(path + '/control', take).status, 200)
        app.handlers['terminal_target'] = lambda alias, key: {'usable': True, 'proof': 'e' * 64}
        changed = self.owner.post(path + '/operator', {'sql': 'SELECT id FROM picked'})
        self.assertEqual(changed.error['code'], 'CONNECTION_CHANGED')
        self.assertEqual(self.state(sid)['control_state'], 'available')
        self.assertEqual(f.query('ROLLBACK', '--unsafe')['session_id'], sid)

    def test_original_ssh_approval_and_exit_code_follow_the_human_actor(self):
        self.console('ssh')
        sid = self.ssh('export BK_SAMPLE=1')['session_id']
        path = '/api/terminals/' + sid
        self.owner.post(path + '/control', {'action': 'take', 'minutes': 2})
        interactive = self.owner.post(path + '/operator', {'command': 'sudo -i'})
        self.assertIn(interactive.error['code'], ('UNSUPPORTED_PRIVILEGE', 'SUDO_DENIED'))
        command = 'sudo -u operator -- echo permission-checked'
        request = self.owner.post(path + '/operator', {'command': command})
        self.assertEqual(request.error['code'], 'APPROVAL_REQUIRED', request.text)
        rid = request.error['request_id']
        self.assertEqual(self.fixture.policy.get_approval('ssh', rid)['requester'], 'web')
        resumed = self.owner.post(path + '/approvals/' + rid + '/approve', {'resume': True})
        self.assertTrue(resumed.data['resumed'], resumed.text)
        result = self.owner.post(path + '/operator', {'command': '(exit 17)'})
        self.assertEqual(result.data['exit_code'], 17)
        self.assertTrue(any(event['actor'] == 'web' and event['action'] == 'terminal_operator'
                            and event['note'] == 'exit_code=17' for event in self.fixture.policy.read_audit('ssh')))

    def test_native_web_sql_after_revoking_the_window_uses_the_policy_again(self):
        self.console('db')
        f = self.fixture
        f.policy.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': True}}})
        sid = self.owner.post('/api/terminals', {'alias': 'fixture'}).data['id']
        path = '/api/terminals/' + sid
        body = {'sql': 'INSERT INTO items VALUES(77)', 'write': True}
        ask = self.owner.post(path + '/query', body)
        self.assertEqual(ask.error['code'], 'APPROVAL_REQUIRED')
        self.assertTrue(self.owner.post(path + '/approvals/' + ask.error['request_id'] + '/approve',
                                        {'resume': True}).data['resumed'])
        self.assertEqual(self.owner.post(path + '/control', {'action': 'take', 'approval_mode': 'manual', 'minutes': 2}).status, 200)
        self.assertEqual(self.owner.post(path + '/query', body).status, 200)
        self.assertEqual(self.owner.post(path + '/control', {'action': 'release'}).status, 200)
        self.assertEqual(self.owner.post(path + '/query', body).error['code'], 'APPROVAL_REQUIRED')
        self.assertEqual(self.owner.post(path + '/close', {}).status, 200)
        with closing(sqlite3.connect(f.file)) as reader:
            self.assertEqual(reader.execute('SELECT COUNT(*) FROM items WHERE id=77').fetchone(), (2,))

    def test_cli_input_is_refused_while_a_manual_command_and_its_release_are_in_flight(self):
        self.console('ssh')
        sid = self.ssh('pwd')['session_id']
        path = '/api/terminals/' + sid
        self.assertEqual(self.owner.post(path + '/control', {'action': 'take', 'minutes': 1}).status, 200)
        f = self.fixture
        command = 'touch "$HOME/manual-started"; while [ ! -e "$HOME/manual-finish" ]; do sleep .05; done'
        with ThreadPoolExecutor(2) as pool:
            running = pool.submit(self.owner.post, path + '/operator', {'command': command})
            try:
                deadline = time.monotonic() + 3
                while not (f.home / 'manual-started').exists() and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertTrue((f.home / 'manual-started').exists())
                releasing = pool.submit(self.owner.post, path + '/control', {'action': 'release'})
                refused = self.ssh('touch "$HOME/queued-write"', rc=1)
                self.assertEqual(refused['error']['code'], 'OPERATOR_IN_CONTROL')
                self.assertFalse(releasing.done())
            finally:
                (f.home / 'manual-finish').touch()
            self.assertEqual(running.result().status, 200)
            self.assertEqual(releasing.result().status, 200)
        self.assertEqual(self.ssh('pwd')['session_id'], sid)
        self.assertFalse((f.home / 'queued-write').exists())

    def test_policy_edit_revokes_a_manual_window_before_the_next_write(self):
        self.console('db')
        f = self.fixture
        f.policy.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': True}}})
        sid = f.query('SELECT 1')['session_id']
        path = '/api/terminals/' + sid
        take = {'action': 'take', 'approval_mode': 'manual', 'minutes': 2}
        self.assertEqual(self.owner.post(path + '/control', take).status, 200)
        f.policy.write_policy('db', {'defaults': {'max_level': 'write', 'allowed_tables': ['items'], 'approval': {'write': True}}})
        sql = 'INSERT INTO items VALUES (33)'
        self.assertEqual(self.owner.post(path + '/operator', {'sql': sql, 'write': True}).error['code'], 'CONTROL_REQUIRED')
        self.assertEqual(f.query(sql, '--write', rc=6)['error']['code'], 'APPROVAL_REQUIRED')

    def test_explicit_sqlite_main_and_implicit_main_point_to_the_same_open_database(self):
        self.console('db')
        f = self.fixture
        sid = f.query('CREATE TEMP TABLE original AS SELECT 57 AS id', '--unsafe', '--database', 'main')['session_id']
        path = '/api/terminals/' + sid
        took = self.owner.post(path + '/control', {'action': 'take', 'minutes': 2})
        self.assertEqual(took.status, 200, took.text)
        self.assertEqual(self.owner.post(path + '/operator', {'sql': 'INSERT INTO items SELECT id FROM original', 'write': True}).status, 200)
        self.assertEqual(self.owner.post(path + '/control', {'action': 'release'}).status, 200)
        continued = f.query('SELECT id FROM items WHERE id=57', '--database', 'main')
        self.assertEqual((continued['session_id'], continued['rows']), (sid, [[57]]))
