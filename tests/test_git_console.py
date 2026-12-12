"""Exercise the Git routes through the same authenticated HTTP server as SSH/DB."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'bindconsole'), str(ROOT / 'bindconsole/tests/backend')]
import bindkit_console as bc
import bindkit_git
from test_console import TestClient


class GitConsoleTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.home = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        stack.enter_context(patch.dict(os.environ, {'HOME': str(self.home), 'PATH': os.environ['PATH'],
                                                   'GIT_CONFIG_NOSYSTEM': '1'}, clear=True))
        stack.enter_context(patch.object(bindkit_git, 'require_keychain'))
        stack.enter_context(patch.object(bindkit_git, 'is_macos', return_value=True))
        self.stderr = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.server = bc.create_server('ssh', port=0, home=str(self.home), policy=False)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
        self.client = TestClient(self.server.server_address[1])
        self.base = '/api/git/'
        self.repo = self.home / 'selected'
        subprocess.run(['git', 'init', '--quiet', '--template=', str(self.repo)], cwd=self.home, check=True)
        self.git('remote', 'add', 'office', 'https://code.example/team/work.git')

    def git(self, *args):
        subprocess.run(['git', *args], cwd=self.repo, check=True, capture_output=True)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)

    def login(self):
        self.assertEqual(self.client.post('/api/setup', {'password': 'Synthetic-only-123'}).status, 201)
        self.client.csrf = self.client.post('/api/login', {'password': 'Synthetic-only-123'}).data['csrf_token']

    def test_authentication_csrf_and_platform(self):
        for action in ('repos', 'accounts', 'preview', 'bind', 'test', 'unbind'):
            self.assertEqual(self.client.post(self.base + action, {}).status, 401)
        self.assertEqual(self.client.get(self.base + 'repos').status, 401)
        self.login()
        for action in ('repos', 'accounts', 'preview', 'bind', 'test', 'unbind'):
            self.assertEqual(self.client.post(self.base + action, {}, csrf=None).status, 403)
        with patch.object(bindkit_git, 'is_macos', return_value=False):
            result = self.client.get(self.base + 'repos')
            self.assertEqual(result.status, 200, result.text)
            self.assertFalse(result.data['supported'])
            self.assertNotEqual(self.client.post(self.base + 'repos', {'path': str(self.repo)}).status, 200)
            self.assertNotEqual(self.client.post(self.base + 'unbind', {'repo_id': 'x', 'binding_id': 'y'}).status, 200)
        self.assertFalse((self.home / '.bindconsole/git-remotes.json').exists())

    def test_save_account_is_local_only_and_password_not_logged(self):
        self.login()
        data = dict(site='https://git.example', username='alice', password='synthetic-marker', confirm_http=False)
        with patch.object(bindkit_git, 'store_web') as store:
            with patch.object(self.server.RequestHandlerClass, '_source', return_value='192.0.2.3'):
                self.assertEqual(self.client.post(self.base + 'accounts', data).status, 403)
                store.assert_not_called()
            result = self.client.post(self.base + 'accounts', data)
            self.assertEqual(result.status, 200, result.text)
            self.assertEqual(store.call_count, 1)
        state = (self.home / '.bindconsole/git-remotes.json').read_text()
        audit = (self.home / '.bindconsole/audit.log').read_text()
        self.assertIn('git.accounts', audit)
        self.assertNotIn(data['password'], result.text + state + audit + self.stderr.getvalue())

    def test_web_flow_redaction_and_audit(self):
        self.login()
        sentinel = 'private-fixture-marker'
        self.git('remote', 'add', 'unsafe', 'https://acct:' + sentinel + '@example.test/a.git')
        response = self.client.post(self.base + 'repos', {'path': str(self.repo)})
        self.assertEqual(response.status, 200, response.text)
        self.assertNotIn(sentinel, response.text)
        rid = response.data['id']
        self.git('remote', 'remove', 'unsafe')
        opts = dict(repo_id=rid, remote='office', direction='fetch', index=0, username='demo', use_http_path=True)
        for action, body in [('preview', dict(opts, password=sentinel)), ('bind', {'preview_id': sentinel}),
                             ('test', {'repo_id': rid, 'binding_id': 'a' * 32})]:
            resp = self.client.post(self.base + action, body)
            self.assertGreaterEqual(resp.status, 400)
            self.assertNotIn(sentinel, resp.text)
        p = self.client.post(self.base + 'preview', opts)
        self.assertEqual(p.status, 200, p.text)
        b = self.client.post(self.base + 'bind', {'preview_id': p.data['preview_id']})
        self.assertEqual(b.status, 200, b.text)
        bid = b.data['bindings'][0]['id']
        with patch.object(bindkit_git, 'test_read', return_value={'readable': True, 'status': 'empty', 'message': '可读，未公布引用。'}):
            resp = self.client.post(self.base + 'test', {'repo_id': rid, 'binding_id': bid})
            self.assertEqual(resp.status, 200, resp.text)
            self.assertEqual(resp.data['status'], 'empty')
        self.assertEqual(self.client.post(self.base + 'unbind', {'repo_id': rid, 'binding_id': bid}).status, 200)
        audit = (self.home / '.bindconsole/audit.log').read_text()
        for action in ('bind', 'test', 'unbind'):
            self.assertIn('git.' + action, audit)
        self.assertNotIn('a' * 32, audit)
        self.assertIn('office', audit)
        self.assertNotIn(sentinel, (self.home / '.bindconsole/git-remotes.json').read_text() + audit + self.stderr.getvalue())

if __name__ == '__main__':
    unittest.main()
