"""Exercise both workspaces through the installed commands and their HTTP interface."""
import base64
from contextlib import closing
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener


ROOT = Path(__file__).resolve().parents[1]


class UnifiedInstallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bindkit-unified-')
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.bin = self.home / '.local/bin'
        self.runtime = self.home / '.bindconsole'
        fixture_bin = self.home / 'fixture-bin'
        fixture_bin.mkdir()
        (fixture_bin / 'python3').symlink_to(sys.executable)
        # A pending server must never dial, and adapters must come from this installation.
        for name in ('ssh', 'sshbind', 'dbbind'):
            trap = fixture_bin / name
            trap.write_text('#!/usr/bin/env python3\nfrom pathlib import Path\n'
                            '(Path.home() / "unexpected-command").touch()\nraise SystemExit(91)\n')
            trap.chmod(0o700)
        self.env = {'HOME': str(self.home), 'BINDCONSOLE_HOME': str(self.runtime),
                    'PATH': str(fixture_bin) + os.pathsep + os.defpath,
                    'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONNOUSERSITE': '1'}
        self.opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
        self.csrf = None
        self.server = None
        self.addCleanup(self.stop_console)

    def command(self, *argv, success=True):
        result = subprocess.run(argv, cwd=self.home, env=self.env, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode == 0, success, result.stderr + result.stdout)
        return result.stdout

    def loopback_port(self):
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        self.assertNotEqual(port, 8790)
        return port

    def api(self, path, body=None, *, status=200, csrf=True):
        headers = {'Content-Type': 'application/json'}
        if csrf and self.csrf:
            headers['X-Bindconsole-CSRF'] = self.csrf
        payload = None if body is None else json.dumps(body).encode()
        request = Request(self.url + path, data=payload, headers=headers)
        try:
            response = self.opener.open(request, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            self.assertEqual(response.status, status, path)
            result = json.load(response)
        self.assertEqual(result['ok'], status < 400, path)
        return result['data'] if result['ok'] else result['error']

    def login(self, tool):
        credentials = {'password': 'synthetic-console-password'}
        self.api(f'/{tool}/api/setup', credentials, status=201)
        self.csrf = self.api(f'/{tool}/api/login', credentials)['csrf_token']

    def start_console(self, tool, cwd, port):
        self.port = port
        self.url = f'http://127.0.0.1:{port}'
        flags = ['--startserver', '--host', '127.0.0.1', '--port', str(port)]
        log = cwd / 'console.log'
        with log.open('w') as stream:
            self.server = subprocess.Popen([self.bin / (tool + 'bind'), *flags], cwd=cwd, env=self.env,
                                           stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 7
        while self.server.poll() is None and time.monotonic() < deadline:
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.25):
                    break
            except ConnectionRefusedError:
                time.sleep(.03)
        else:
            self.fail('Installed console did not start: ' + log.read_text())

    def stop_console(self):
        if self.server is None:
            return
        self.server.terminate()
        try:
            self.server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.server.kill()
            self.server.wait()
            self.fail('The foreground console did not stop')
        self.server = None
        with socket.socket() as probe:
            self.assertNotEqual(probe.connect_ex(('127.0.0.1', self.port)), 0,
                                'Another console is still listening on the same port')

    def exercise(self, tool, physical_command):
        database = self.home / 'fixture.sqlite'
        with closing(sqlite3.connect(database)) as db:
            db.executescript('CREATE TABLE readings(value INTEGER); INSERT INTO readings VALUES (37);')
        (self.home / '.dbbind.json').write_text(json.dumps({
            'databases': {'measurements': {'engine': 'sqlite', 'file': str(database)}}}))
        (self.home / '.ssh/sshbind/servers.json').write_text(json.dumps({
            'servers': {'offline': {'host': '127.0.0.1', 'user': 'fixture', 'port': 1,
                                    'installed': False, 'verification_status': 'pending'}}}))
        self.start_console(tool, self.home, self.loopback_port())

        for path in ('/ssh/api/servers', '/db/api/databases'):
            self.assertEqual(self.api(path, status=401)['code'], 'AUTH_REQUIRED')
        for workspace in ('ssh', 'db'):
            with self.opener.open(f'{self.url}/{workspace}/', timeout=5) as page:
                self.assertIn(f'window.__BINDCONSOLE_TOOL__ = "{workspace}"'.encode(), page.read())
        asset = '/vendor/xterm-6.0.0/xterm.js'
        with self.opener.open(self.url + '/ssh' + asset, timeout=5) as response:
            self.assertTrue(response.read() == (ROOT / ('bindconsole/web' + asset)).read_bytes(),
                            'SSH page must serve the shipped terminal asset')
        self.login(tool)
        servers = self.api('/ssh/api/servers')['servers']
        self.assertEqual([(s['name'], s['usable']) for s in servers], [('offline', False)])
        databases = self.api('/db/api/databases')['databases']
        self.assertEqual([(d['alias'], d['usable']) for d in databases], [('measurements', True)])
        for path in ('/db/api/servers', '/ssh/api/databases'):
            self.assertEqual(self.api(path, status=404)['code'], 'NOT_FOUND')

        ssh_open = {'alias': 'offline'}
        for path, body in (('/ssh/api/terminals', ssh_open), ('/db/api/terminals', {'alias': 'measurements'})):
            self.assertEqual(self.api(path, body, status=403, csrf=False)['code'], 'CSRF_MISSING')
        self.assertEqual(self.api('/ssh/api/terminals', ssh_open, status=409)['code'], 'CONNECTION_UNAVAILABLE')
        sid = self.api('/db/api/terminals', {'alias': 'measurements'})['id']
        terminal = '/db/api/terminals/' + sid
        try:
            other = 'dbbind' if tool == 'ssh' else 'sshbind'
            self.command(self.bin / other, *self.server.args[1:])
            self.assertIsNone(self.server.poll(), 'The first console must keep serving the same session')
            result = self.api(terminal + '/query', {'sql': 'SELECT value FROM readings'})
            self.assertEqual((result['columns'], result['rows']), (['value'], [[37]]))
        finally:
            self.api(terminal + '/close', {})
        self.assertFalse((self.home / 'unexpected-command').exists())
        # Inspect the actual installed command's default without contacting port 8790.
        default_port = self.command(sys.executable, '-c',
            "import runpy, sys\nparse = runpy.run_path(sys.argv[1])['_parse_startserver_args']\n"
            "print(parse(['--startserver'])[0])", physical_command)
        self.assertEqual(default_port.strip(), '8790')

    def test_sshbind_core_install_serves_both_workspaces(self):
        self.command(ROOT / 'install.sh')
        self.exercise('ssh', self.bin / 'sshbind')

    def test_terminal_approval_resumes_the_web_query_or_its_waiting_agent_once(self):
        self.command(ROOT / 'install.sh')
        database = self.home / 'notebook.sqlite'
        with closing(sqlite3.connect(database)) as db:
            db.execute('CREATE TABLE entries(origin TEXT)')
        (self.home / '.dbbind.json').write_text(json.dumps({'databases': {
            'notebook': {'engine': 'sqlite', 'file': str(database), 'read_only': False}}}))
        (self.home / '.dbbind/policy.json').write_text(json.dumps({'version': 1, 'defaults': {
            'max_level': 'write', 'approval': {'write': True}}}))
        self.start_console('ssh', self.home, self.loopback_port())
        self.login('ssh')
        base = '/db/api/terminals'
        web = self.api(base, {'alias': 'notebook'})['id']
        self.addCleanup(self.api, f'{base}/{web}/close', {})

        def entries():
            with closing(sqlite3.connect(database)) as db:
                return [row[0] for row in db.execute('SELECT origin FROM entries ORDER BY rowid')]

        first = self.api(f'{base}/{web}/query', {
            'sql': "INSERT INTO entries VALUES ('manual')", 'write': True}, status=409)
        self.assertEqual(first['code'], 'APPROVAL_REQUIRED')
        approval, = self.api(f'{base}/{web}/approvals')['approvals']
        self.assertEqual(approval['id'], first['request_id'])
        self.assertTrue(approval['can_resume'])
        decision = f"{base}/{web}/approvals/{approval['id']}/approve"
        self.assertEqual(self.api(decision, {'resume': True}, status=403, csrf=False)['code'], 'CSRF_MISSING')
        self.assertEqual(entries(), [])
        self.assertTrue(self.api(decision, {'resume': True})['resumed'])
        self.assertEqual(entries(), ['manual'])

        self.env['BINDKIT_AGENT_ID'] = 'waiting-test-agent'
        cli = self.bin / 'dbbind'
        agent = json.loads(self.command(cli, 'exec', '--json', 'notebook', 'SELECT 1'))['session_id']
        self.addCleanup(self.command, cli, 'session', 'close', 'notebook')
        agent_page = f'{base}/{agent}/approvals'
        argv = [cli, 'exec', '--json', '--write', '--wait-approval', '20',
                'notebook', "INSERT INTO entries VALUES ('agent')"]
        with subprocess.Popen(argv, env=self.env, cwd=self.home, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as caller:
            try:
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline and caller.poll() is None:
                    pending = self.api(agent_page)['approvals']
                    if pending:
                        break
                    time.sleep(.05)
                else:
                    self.fail('Agent did not wait for its approval in the terminal')
                request, = pending
                self.assertFalse(request['can_resume'])
                self.assertEqual(entries(), ['manual'])
                decision = f"{agent_page}/{request['id']}/approve"
                control = f'{base}/{agent}/control'
                self.api(control, {'action': 'take', 'minutes': 1, 'approval_mode': 'policy'})
                try:
                    self.assertFalse(self.api(decision, {'resume': False})['resumed'])
                    with self.assertRaises(subprocess.TimeoutExpired):
                        caller.wait(timeout=.6)
                    self.assertEqual(entries(), ['manual'])
                finally:
                    self.api(control, {'action': 'release'})
                out, err = caller.communicate(timeout=8)
            finally:
                if caller.poll() is None:
                    caller.terminate()
        self.assertEqual(caller.returncode, 0, err)
        self.assertIn(request['id'], err)
        self.assertEqual(json.loads(out)['session_id'], agent)
        self.assertEqual(entries(), ['manual', 'agent'])

        sql = "INSERT INTO entries VALUES ('returned')"
        argv = [cli, 'exec', '--json', '--write', 'notebook', sql]
        original = subprocess.run(argv, env=self.env, cwd=self.home, capture_output=True, text=True, timeout=8)
        self.assertEqual(original.returncode, 6)
        rid = json.loads(original.stdout)['error']['request_id']
        self.assertFalse(self.api(f'{agent_page}/{rid}/approve', {'resume': False})['resumed'])
        self.assertEqual(entries(), ['manual', 'agent'])
        self.command(*argv)
        self.assertEqual(entries(), ['manual', 'agent', 'returned'])

    def test_operator_takes_the_original_agent_database_and_returns_it_after_manual_writes(self):
        self.command(ROOT / 'install.sh')
        database = self.home / 'shared.sqlite'
        with closing(sqlite3.connect(database)) as db:
            db.execute('CREATE TABLE observations(value INTEGER)')
        (self.home / '.dbbind.json').write_text(json.dumps({'databases': {
            'shared': {'engine': 'sqlite', 'file': str(database), 'read_only': False}}}))
        (self.home / '.dbbind/policy.json').write_text(json.dumps({'version': 1, 'defaults': {
            'max_level': 'write', 'approval': {'write': True}}}))
        self.env['BINDKIT_AGENT_ID'] = 'shared-operator-fixture'
        cli = self.bin / 'dbbind'
        args = [cli, 'exec', '--json']
        sid = json.loads(self.command(*args, 'shared', 'SELECT 42'))['session_id']
        self.addCleanup(self.command, cli, 'session', 'close', 'shared')
        self.start_console('db', self.home, self.loopback_port())
        self.login('db')
        base = '/db/api/terminals/' + sid
        session, = self.api('/db/api/terminals')['sessions']
        self.assertEqual(session.get('control_state'), 'available')
        take = {'action': 'take', 'minutes': 5, 'approval_mode': 'manual'}
        self.assertEqual(self.api(base + '/control', take, status=403, csrf=False)['code'], 'CSRF_MISSING')
        self.api(base + '/control', take)
        held, = self.api('/db/api/terminals')['sessions']
        self.assertEqual((held['id'], held['control_state'], held['control_mode']), (sid, 'mine', 'manual'))
        self.assertGreater(held['control_expires_at'], time.time())
        stmt = 'INSERT INTO observations VALUES (72)'
        self.api(base + '/operator', {'sql': stmt, 'write': True})
        blocked = subprocess.run([*args, '--write', 'shared', stmt], env=self.env, cwd=self.home,
                                 capture_output=True, text=True, timeout=8)
        self.assertNotEqual(blocked.returncode, 0)
        self.api(base + '/control', {'action': 'release'})
        after = json.loads(self.command(*args, 'shared', 'SELECT value FROM observations'))
        self.assertEqual((after['session_id'], after['rows']), (sid, [[72]]))
        retry = subprocess.run([*args, '--write', 'shared', stmt], env=self.env, cwd=self.home,
                               capture_output=True, text=True, timeout=8)
        self.assertEqual(retry.returncode, 6, retry.stderr)
        data = self.api(base + '/output')
        self.assertIn(b'INSERT INTO observations', base64.b64decode(data['data']))

    def test_restart_in_another_project_opens_its_own_database_for_the_same_alias(self):
        self.command(ROOT / 'install.sh')
        first, second = self.home / 'project-A', self.home / 'project-B'
        for project in (first, second):
            project.mkdir()
            (project / '.dbbind.json').write_text(json.dumps({
                'databases': {'shared': {'engine': 'sqlite', 'file': 'readings.sqlite'}}}))
            with closing(sqlite3.connect(project / 'readings.sqlite')) as db:
                db.execute('CREATE TABLE readings(project TEXT)')
                db.execute('INSERT INTO readings VALUES (?)', (project.name,))
                db.commit()

        port = self.loopback_port()
        self.start_console('db', first, port)
        self.login('db')
        base = '/db/api/terminals'
        query = {'sql': 'SELECT project FROM readings'}
        open_sessions = set()

        def open_from_list(project):
            entry, = self.api('/db/api/databases')['databases']
            self.assertEqual((entry['alias'], entry['usable'], Path(entry['file'])),
                             ('shared', True, project / 'readings.sqlite'))
            sid = self.api(base, {'alias': entry['alias']})['id']
            open_sessions.add(sid)
            result = self.api(f'{base}/{sid}/query', query)
            self.assertEqual(result['rows'], [[project.name]])
            return sid

        try:
            original = open_from_list(first)
            self.stop_console()
            self.start_console('db', second, port)
            self.assertEqual(self.api('/db/api/status')['csrf_token'], self.csrf)
            prior = self.api(base)['sessions']
            self.assertIn((original, 'open'), [(s['id'], s['state']) for s in prior])

            current = open_from_list(second)
            self.assertNotEqual(original, current)
            old = f'{base}/{original}'
            error = self.api(old + '/query', query, status=409)
            self.assertEqual(error['code'], 'CONNECTION_CHANGED')
            self.assertRegex(error['message'] + error.get('hint', ''), '重新|新建')
            self.api(old + '/close', {})
            open_sessions.remove(original)
            replay = self.api(old + '/output')
            self.assertEqual(replay['state'], 'closed')
            self.assertIn(b'project-A', base64.b64decode(replay['data']))
        finally:
            if open_sessions and (self.server is None or self.server.poll() is not None):
                self.start_console('db', first, port)
            for sid in open_sessions:
                self.api(f'{base}/{sid}/close', {})

    def test_missing_peer_never_loads_an_unrelated_command_from_path(self):
        self.command(ROOT / 'install.sh')
        (self.bin / 'dbbind').unlink()
        self.command(self.bin / 'sshbind', '--startserver', '--port', str(self.loopback_port()), success=False)
        self.assertFalse((self.home / 'unexpected-command').exists())

    def test_dbbind_optional_launcher_serves_both_workspaces(self):
        # Use the installer's runtime-builder seam to exercise the real launchers offline.
        self.command(sys.executable, '-c', """
from pathlib import Path
from runpy import run_path
import sys
source = Path(sys.argv[1])
def runtime_builder(runtime, requirements):
    (runtime / 'bin').mkdir()
    (runtime / 'bin/python').symlink_to(sys.executable)
run_path(str(source / 'scripts/install.py'))['install'](
    source, Path.home(), with_integrations=True, runtime_builder=runtime_builder)
""", str(ROOT))
        self.command(ROOT / 'install.sh')
        self.assertTrue((self.bin / 'dbbind').read_bytes().startswith(b'#!/bin/sh'))
        self.exercise('db', self.home / '.local/share/bindkit/commands/dbbind')


if __name__ == '__main__':
    unittest.main()
