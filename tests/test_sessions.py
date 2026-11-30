import base64
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'bindconsole'))
from bindkit_sessions import Registry, SessionError, _Recorder, agent_request, close_agent, web_dispatch


FIXTURE = '''
class Terminal:
    def __init__(self, emit):
        self.emit = emit
        self.count = 0

    def handle(self, action, payload):
        if action == 'exec':
            self.count += 1
            self.emit(payload['text'])
        return {'count': self.count}

    def close(self):
        pass

def open_terminal(alias, mode, options, emit):
    return Terminal(emit)
'''


class SessionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cli = self.root / 'fixture'
        self.cli.write_text(FIXTURE)
        env = patch.dict(os.environ, {'HOME': tmp.name, 'BINDCONSOLE_HOME': str(self.root / 'console'),
                                     'BINDKIT_AGENT_ID': 'test-owner'})
        env.start()
        self.addCleanup(env.stop)
        self.registry = Registry()
        self.addCleanup(self.close_workers)

    def close_workers(self):
        for row in self.registry.list('ssh', ''):
            if row['state'] != 'closed':
                self.registry.request(self.registry.get('ssh', row['id']), 'close', {})

    def run_command(self, text):
        return agent_request('ssh', self.cli, 'test', 'exec', {'text': text})

    def test_concurrent_first_calls_share_one_worker_and_cursor_replays_after_close(self):
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(self.run_command, ['hello', 'hello']))
        self.assertEqual({row['count'] for row in results}, {1, 2})
        sid = results[0]['session_id']
        self.assertEqual(sid, results[1]['session_id'])
        row = self.registry.get('ssh', sid)
        first = self.registry.output(row, 0)
        self.assertEqual(base64.b64decode(first['data']), b'hellohello')
        self.run_command('三')
        second = self.registry.output(row, first['offset'])
        self.assertEqual(base64.b64decode(second['data']).decode(), '三')
        self.assertEqual(close_agent('ssh', 'test'), 1)
        self.assertEqual(self.registry.output(row, second['offset'])['state'], 'closed')
        self.assertNotEqual(self.run_command('new')['session_id'], sid)

    def test_agent_identity_isolated_and_web_may_only_read_its_transcript(self):
        sid = self.run_command('one')['session_id']
        with patch.dict(os.environ, {'BINDKIT_AGENT_ID': 'another'}):
            self.assertEqual(self.run_command('two')['count'], 1)
        app = type('App', (), {'tool': 'ssh', 'runtime_dir': str(self.root / 'console')})()
        auth = type('Auth', (), {'nonce': 'browser'})()
        sessions = web_dispatch(app, auth, 'GET', [], {}, {})['sessions']
        self.assertEqual(len(sessions), 2)
        self.assertFalse(any(s['writable'] for s in sessions))
        self.assertNotIn('owner', sessions[0])
        result = web_dispatch(app, auth, 'GET', [sid, 'output'], {}, {'offset': ['0']})
        self.assertEqual(base64.b64decode(result['data']), b'one')
        for action in ('input', 'close', 'query', 'resize'):
            with self.subTest(action=action), self.assertRaises(SessionError) as error:
                web_dispatch(app, auth, 'POST', [sid, action], {}, {})
            self.assertEqual(error.exception.status, 403)
        with self.assertRaises(SessionError):
            self.registry.get('db', sid)

    def test_disconnect_after_dispatch_never_replays(self):
        self.cli.write_text(FIXTURE.replace("self.count += 1", "import os; os._exit(23)"))
        with self.assertRaises(SessionError) as failure:
            self.run_command('once')
        self.assertEqual(failure.exception.code, 'EXECUTION_STATE_UNKNOWN')
        rows = self.registry.list('ssh', '')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['state'], 'closed')

    def test_recording_preserves_prompt_and_filters_private_key_across_reads(self):
        path = self.root / 'screen'
        path.touch()
        screen = _Recorder(path)
        screen.write(b'prompt $ ')
        self.assertEqual(path.read_bytes(), b'prompt $ ')
        for part in (b'---', b'--BEGIN OPEN', b'SSH PRIVATE KEY-----', b'fixture material',
                     b'-----END OPEN', b'SSH PRIVATE KEY-----', b'\r\nend'):
            screen.write(part)
        screen.close()
        self.assertEqual(path.read_bytes(), b'prompt $ [REDACTED]\r\nend')

    def test_http_login_csrf_terminal_owner_and_logout(self):
        from bindkit_console import create_server
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'bindconsole/tests/backend'))
        from test_console import TestClient

        server = create_server('ssh', 0, home=str(self.root), policy=False,
                               handlers={'resource': 'servers', 'terminal_cli': str(self.cli),
                                         'get': lambda name: {'usable': name == 'test'}})
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = '/api/terminals'
        first = TestClient(server.server_address[1])
        self.assertEqual(first.get(url).status, 401)
        password = 'fixture-login-only'
        self.assertEqual(first.post('/api/setup', {'password': password}).status, 201)
        first.csrf = first.post('/api/login', {'password': password}).data['csrf_token']
        self.assertEqual(first.post(url, {'alias': 'test'}, csrf=None).status, 403)
        self.assertEqual(first.post(url, {'alias': 'pending'}).status, 409)
        self.assertEqual(first.post(url, {'alias': 'test', 'config': '/tmp/other'}).status, 400)
        opened = first.post(url, {'alias': 'test'})
        self.assertEqual(opened.status, 200, opened.text)
        self.assertTrue(opened.data['writable'])
        sid = opened.data['id']
        path = url + '/' + sid
        reg = Registry(server.app.runtime_dir)
        with self.assertRaises(SessionError) as unauthenticated_writer:
            reg.request(reg.get('ssh', sid), 'input', {'data': 'YQ=='})
        self.assertEqual(unauthenticated_writer.exception.code, 'READ_ONLY')
        self.assertEqual(first.post(path + '/resize', {'cols': 100, 'rows': 36}).status, 200)
        self.assertEqual(first.get(path + '/output').data['cols'], 100)
        self.assertEqual(first.post(path + '/input', {'data': ':'}).status, 400)
        self.assertEqual(first.post(path + '/query', {'sql': 'select 1'}).status, 400)
        other = TestClient(server.server_address[1])
        other.csrf = other.post('/api/login', {'password': password}).data['csrf_token']
        self.assertFalse(other.get(url).data['sessions'][0]['writable'])
        self.assertEqual(other.post(path + '/input', {'data': 'YQ=='}).status, 403)
        self.assertEqual(other.post('/api/logout', {}).status, 200)
        self.assertEqual(first.get(path + '/output').status, 401)
        deadline = time.monotonic() + 4
        while reg.get('ssh', sid)['state'] != 'closed' and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(reg.get('ssh', sid)['state'], 'closed')
