"""After shutting the console down, stock Git reads a loopback HTTP(S) fixture.

Use the real Git transports, a private temporary CA and a synthetic helper.
No host credential helpers, remote systems, pushes or Keychain items are used.
"""
import base64
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import secrets
import shlex
from pathlib import Path
import shutil
import ssl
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
import bindkit_git_read
from test_console import TestClient


class NativeGitTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('openssl') and shutil.which('git'), 'requires openssl and Git HTTPS')
    def test_standard_git_after_console_shutdown_selects_account_and_path(self):
        for scheme in ('https', 'http'):
            with self.subTest(scheme=scheme):
                self.check_web_auth(scheme)

    def check_web_auth(self, scheme):
        with ExitStack() as stack:
            home = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
            env = {'HOME': str(home), 'PATH': os.environ['PATH'], 'LC_ALL': 'C', 'GIT_CONFIG_NOSYSTEM': '1',
                   'XDG_CONFIG_HOME': str(home / 'xdg'), 'GIT_TERMINAL_PROMPT': '0',
                   'GIT_ASKPASS': '/usr/bin/false', 'SSH_ASKPASS': '/usr/bin/false'}
            stack.enter_context(patch.dict(os.environ, env, clear=True))
            repo = home / 'checkout'
            def git(*args, cwd=None, overrides=None):
                return subprocess.run(['git', *args], cwd=cwd or repo, env=dict(env, **(overrides or {})),
                                      check=True, capture_output=True, timeout=10, text=True).stdout
            git('init', '-q', '--template=', str(repo), cwd=home)
            conf = home / 'openssl.cnf'
            conf.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n'
                            '[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:TRUE\n')
            subprocess.run(['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-x509', '-days', '1',
                            '-keyout', 'tls.key', '-out', 'ca.crt', '-config', str(conf)],
                           cwd=home, check=True, capture_output=True, timeout=15)
            seen = []
            passwords = {u: secrets.token_urlsafe(30) for u in ('alice+work', 'bob')}
            reject = False
            class Refs(BaseHTTPRequestHandler):
                # Keep the challenge and authenticated retry on the same TLS
                # connection. Both responses have an explicit Content-Length.
                protocol_version = 'HTTP/1.1'

                def do_GET(self):
                    path = self.path.split('?')[0]
                    user = 'alice+work' if path.startswith('/alpha+team.git/') else 'bob'
                    auth = base64.b64encode((user + ':' + passwords[user]).encode()).decode()
                    if reject or self.headers.get('Authorization') != 'Basic ' + auth:
                        self.send_response(401)
                        self.send_header('WWW-Authenticate', 'Basic realm="fixture"')
                        self.send_header('Content-Length', '0')
                        self.end_headers()
                        return
                    seen.append(user)
                    payload = (('a' * 40 + '\trefs/heads/main\n') if path.endswith('/info/refs')
                               else 'ref: refs/heads/main\n').encode()
                    self.send_response(200)
                    self.send_header('Content-Type', 'text/plain')
                    # GnuTLS needs a framed response when the fixture closes its TLS socket.
                    self.send_header('Content-Length', str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

                def log_message(self, fmt, *args):
                    pass

            remote = ThreadingHTTPServer(('127.0.0.1', 0), Refs)
            if scheme == 'https':
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.load_cert_chain(str(home / 'ca.crt'), str(home / 'tls.key'))
                remote.socket = tls.wrap_socket(remote.socket, server_side=True)
            thread = threading.Thread(target=remote.serve_forever, daemon=True)
            thread.start()
            stack.callback(thread.join, 2)
            stack.callback(remote.server_close)
            stack.callback(remote.shutdown)
            port = remote.server_address[1]
            git('remote', 'add', 'origin', 'https://github.com/example/example.git')
            for name in ('alpha', 'beta'):
                git('remote', 'add', name, scheme + ('://alice+work@localhost:%s/alpha+team.git' % port if name == 'alpha'
                                                     else '://localhost:%s/beta.git' % port))
            git('config', '--global', 'http.sslCAInfo', str(home / 'ca.crt'))
            git('config', '--global', 'credential.helper', 'manager')
            original_global = (home / '.gitconfig').read_bytes()
            bin_dir = home / 'helpers'
            bin_dir.mkdir()
            transport = Path(git('--exec-path').strip()) / ('git-remote-' + scheme)
            self.assertTrue(transport.is_file(), 'test requires the native Git web transport')
            (bin_dir / transport.name).symlink_to(transport)
            helper = bin_dir / 'git-credential-osxkeychain'
            helper.write_text('#!' + sys.executable + '\n' + """
import os, pathlib, sys
base = pathlib.Path(__file__).parent
op = sys.argv[1]
fields = dict(line.rstrip('\\n').split('=', 1) for line in sys.stdin if '=' in line)
user = fields.get('username')
if user not in ('alice+work', 'bob'):
    sys.exit(1)
with (base / 'operations').open('a') as log:
    log.write(op + ' ' + user + '\\n')
item = base / ('item-' + user)
if op == 'get':
    with (base / 'calls').open('a') as log:
        log.write(user + ' ' + fields.get('path', '-') + ' ' + fields['host'] + '\\n')
    if item.exists():
        print('password=' + item.read_text())
elif op == 'store':
    os.umask(0o077)
    item.write_text(fields['password'])
elif op == 'erase' and item.exists():
    item.unlink()
""")
            helper.chmod(0o755)
            fallback = bin_dir / 'git-credential-manager'
            fallback.write_text('#!/bin/sh\n: > "$(dirname "$0")/unexpected-default-helper"\nexit 1\n')
            fallback.chmod(0o755)
            # Only test discovery is substituted. The API uses the real HTTP(S) transport and
            # the production get-only adapter. Inject a preceding helper to verify a chain reset.
            git_bin = shutil.which('git')
            def fixture_tools(_home, child_env, _repo, for_store=False):
                child_env.update(GIT_EXEC_PATH=str(bin_dir), GIT_SSL_CAINFO=str(home / 'ca.crt'),
                                 GIT_CONFIG_COUNT='1', GIT_CONFIG_KEY_0='credential.helper',
                                 GIT_CONFIG_VALUE_0='manager')
                return git_bin, str(helper)
            stack.enter_context(patch.object(bindkit_git_read, '_keychain_tools', side_effect=fixture_tools))
            stack.enter_context(patch.object(bindkit_git, 'is_macos', return_value=True))
            with ExitStack() as console:
                server = bc.create_server('ssh', port=0, home=str(home), policy=False)
                service = threading.Thread(target=server.serve_forever, daemon=True)
                service.start()
                console.callback(service.join, 2)
                console.callback(server.server_close)
                console.callback(server.shutdown)
                client = TestClient(server.server_address[1])
                client.post('/api/setup', {'password': 'Synthetic-only-123'})
                client.csrf = client.post('/api/login', {'password': 'Synthetic-only-123'}).data['csrf_token']
                rid = client.post('/api/git/repos', {'path': str(repo)}).data['id']
                for alias, user in [('alpha', 'alice+work'), ('beta', 'bob')]:
                    p = client.post('/api/git/preview', dict(repo_id=rid, remote=alias, direction='fetch',
                                                            index=0, username=user, use_http_path=True))
                    self.assertEqual(p.status, 200, p.text)
                    confirm = {'preview_id': p.data['preview_id']}
                    if scheme == 'http':
                        confirm['confirm_http'] = True
                    if alias == 'beta':
                        confirm['password'] = passwords[user]
                    bound = client.post('/api/git/bind', confirm)
                    self.assertEqual(bound.status, 200, bound.text)
                    self.assertFalse(passwords[user] in bound.text)
                    bid = next(b['id'] for b in bound.data['bindings'] if b['remote'] == alias)
                    verify_command = p.data['verify_command']
                    # A disposable test operator types into a real PTY. No password in argv/env.
                    # Fork the terminal in a single-threaded process, separate from the HTTP server.
                    operator = r"""
import errno, os, pty, select, sys, time
secret = sys.stdin.buffer.readline()
pid, fd = pty.fork()
if pid == 0:
    os.execv('/usr/bin/env', ['env', *sys.argv[1:]])
buf = b''
typed = False
end = time.monotonic() + 8
try:
    while time.monotonic() < end:
        if not select.select([fd], [], [], max(0, end-time.monotonic()))[0]:
            break
        try:
            data = os.read(fd, 4096)
        except OSError as exc:
            if exc.errno != errno.EIO: raise
            data = b''
        if not data: break
        buf = (buf + data)[-512:]
        if not typed and b'Password for' in buf and buf.rstrip().endswith(b':'):
            os.write(fd, secret)
            typed = True
    else:
        sys.exit(1)
finally:
    os.close(fd)
_, status = os.waitpid(pid, 0)
sys.exit(0 if typed and status == 0 else 1)
"""
                    if alias == 'alpha':
                        subprocess.run([sys.executable, '-c', operator, *shlex.split(p.data['login_command'])],
                                       cwd=repo, env=dict(env, GIT_EXEC_PATH=str(bin_dir)),
                                       input=(passwords[user] + '\n').encode(), stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, check=True, timeout=12)
                    ops = bin_dir / 'operations'
                    self.assertIn('store ' + user, ops.read_text().splitlines())
                    for reject in (False, True):
                        previous = ops.read_text().splitlines()
                        response = client.post('/api/git/test', {'repo_id': rid, 'binding_id': bid})
                        self.assertEqual(response.status, 200)
                        self.assertEqual(response.data['status'], 'auth_or_access_denied' if reject else 'readable')
                        self.assertEqual(ops.read_text().splitlines()[len(previous):], ['get ' + user])
                        self.assertFalse((bin_dir / 'unexpected-default-helper').exists())
                        self.assertFalse(passwords[user] in response.text, 'credential in read response')
                    reject = False
                for value in passwords.values():
                    self.assertFalse(value in (home / '.bindconsole/audit.log').read_text(), 'credential in audit')
                    self.assertFalse(value in (home / '.bindconsole/git-remotes.json').read_text(), 'credential in binding metadata')
                before_close = (bin_dir / 'calls').read_text().splitlines()
            self.assertFalse(service.is_alive())
            for alias in ('alpha', 'beta'):
                output = git('ls-remote', '--', alias, overrides={'GIT_EXEC_PATH': str(bin_dir)})
                self.assertIn('refs/heads/main', output)
            self.assertEqual(set(seen), {'alice+work', 'bob'})
            self.assertEqual((bin_dir / 'calls').read_text().splitlines()[len(before_close):],
                             ['alice+work alpha+team.git localhost:%s' % port, 'bob beta.git localhost:%s' % port])
            self.assertFalse((bin_dir / 'unexpected-default-helper').exists())
            self.assertEqual((home / '.gitconfig').read_bytes(), original_global)
            trace = home / 'git-trace'
            # Exercise the displayed command even if the user's terminal had enabled debugging.
            subprocess.run(['/usr/bin/env', *shlex.split(verify_command)], cwd=repo, check=True,
                           env=dict(env, GIT_EXEC_PATH=str(bin_dir), GIT_TRACE=str(trace)), capture_output=True, timeout=10)
            self.assertFalse(trace.exists())
