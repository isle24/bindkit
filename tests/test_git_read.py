"""Real Git, a local transport fixture, and a synthetic osxkeychain. No network or OS keyring."""
import ctypes
import importlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'bindconsole'))
GIT = shutil.which('git')
URL = 'https://git.example.test/team/demo.git'

# Git's remote-helper protocol lets the real ls-remote and credential commands run offline.
TRANSPORT = '''
import json, os, pathlib, subprocess, sys, time
base = pathlib.Path(__file__).parent
mode = (base / 'mode').read_text()
url = sys.argv[2]
def git(*args, **kw):
    return subprocess.run([GIT, *args], **kw)
def cfg(key):
    return git('config', '--get', key, stdout=subprocess.PIPE).stdout.decode().strip()
(base / 'request').write_text(json.dumps({
    'url': url, 'cwd': os.getcwd(), 'username': cfg('credential.username'),
    'use_path': cfg('credential.useHttpPath'), 'extra': cfg('http.extraHeader'),
    'tls': cfg('http.sslVerify'), 'redirects': cfg('http.followRedirects'),
    'prompts': os.environ['GIT_TERMINAL_PROMPT'], 'askpass': os.environ['GIT_ASKPASS'],
    'proxy': os.getenv('https_proxy'), 'trace': os.getenv('GIT_TRACE'),
    'allowed': os.environ['GIT_ALLOW_PROTOCOL'], 'home': os.environ['HOME'],
    'repo_config_visible': bool(cfg('fixture.onlylocal')),
}))
for line in sys.stdin:
    line = line.strip()
    if line == 'capabilities':
        print('fetch\\n', flush=True)
    elif line == 'list':
        if mode == 'hang':
            child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])
            (base / 'pid').write_text(str(child.pid))
            time.sleep(30)
        if mode == 'diagnostic':
            print((base / 'diagnostic').read_text(), file=sys.stderr)
            sys.exit(1)
        if mode in ('private', 'stale', 'missing', 'denied', 'repeat'):
            context = ('url=' + url + '\\n\\n').encode()
            code = git('credential', 'fill', input=context, stdout=subprocess.DEVNULL).returncode
            if code:
                sys.exit(code)
            if mode == 'repeat':
                code = git('credential', 'fill', input=context, stdout=subprocess.DEVNULL).returncode
                if code:
                    sys.exit(code)
            action = 'reject' if mode == 'stale' else 'approve'
            git('credential', action, input=('url=' + url + '\\nusername=demo\\npassword=fixture\\n\\n').encode(),
                stdout=subprocess.DEVNULL, check=True)
            if mode == 'stale':
                print('fatal: Authentication failed for fixture-only-raw-diagnostic', file=sys.stderr)
                sys.exit(1)
        if mode in ('public', 'private', 'many'):
            print('a' * 40 + ' HEAD')
        if mode != 'empty':
            print('a' * 40 + ' refs/heads/main')
        if mode == 'many':
            for i in range(1000):
                print('a' * 40 + ' refs/tags/fixture-' + str(i))
        print('', flush=True)
    else:
        break
'''

NATIVE_HELPER = '''
import pathlib, sys
base = pathlib.Path(__file__).parent
if len(sys.argv) == 1:
    print('usage: git credential-osxkeychain <get|store|erase>', file=sys.stderr)
    sys.exit(1)
op = sys.argv[1]
with (base / 'operations').open('a') as f:
    f.write(op + '\\n')
if op != 'get':
    sys.exit(1)
# Record only nonsecret keys from the synthetic get request.
allowed = ('protocol=', 'host=', 'path=', 'username=')
(base / 'context').write_text(''.join(x for x in sys.stdin if x.startswith(allowed)))
mode = (base / 'mode').read_text()
if mode == 'denied':
    print('fixture-only-raw-diagnostic', file=sys.stderr)
    sys.exit(1)
if mode != 'missing':
    print('password=fixture')
'''


class GitReadTests(unittest.TestCase):
    def setUp(self):
        try:
            self.read = importlib.import_module('bindkit_git_read')
        except ModuleNotFoundError as exc:
            self.fail('Git read interface is missing: ' + exc.name)
        if not GIT:
            self.skipTest('requires Git')
        self.tmp = Path(self.enter(tempfile.TemporaryDirectory())).resolve()
        self.home = self.tmp / 'home'
        self.repo = self.tmp / 'repository'
        self.bin = self.tmp / 'bin'
        self.lib = self.tmp / 'git exec'
        for path in (self.home, self.repo, self.bin, self.lib):
            path.mkdir()
        self.enter(patch.dict(os.environ, {'HOME': str(self.home), 'PATH': str(self.bin) + os.pathsep + os.defpath,
                                            'GIT_CONFIG_NOSYSTEM': '1'}, clear=True))
        subprocess.run([GIT, 'init', '--quiet', '--template=', str(self.repo)], cwd=self.home, check=True)
        self.wrapper = self.bin / 'git'
        # Discovery must use this Git's exec path, even if the helper is absent from PATH.
        self.wrapper.write_text('#!/bin/sh\nif [ "$1" = --exec-path ]; then printf "%s\\n" ' +
                                shlex.quote(str(self.lib)) + '; else exec ' + shlex.quote(GIT) + ' "$@"; fi\n')
        self.wrapper.chmod(0o755)
        self.helper = self.lib / 'git-credential-osxkeychain'
        self.executable(self.helper, NATIVE_HELPER)
        self.executable(self.lib / 'git-remote-https', 'GIT = ' + repr(GIT) + '\n' + TRANSPORT)
        self.mode = self.lib / 'mode'
        self.mode.write_text('public')
        self.enter(patch.object(self.read, '_SYSTEM_PATH', str(self.bin)))
        self.enter(patch.object(self.read.sys, 'platform', 'darwin'))
        self.security = Mock()
        self.lock_flags = 7
        self.os_status = 0

        def flags(keychain, result):
            self.assertIsNone(keychain)
            ctypes.cast(result, ctypes.POINTER(ctypes.c_uint32))[0] = self.lock_flags
            return self.os_status
        self.security.SecKeychainGetStatus.side_effect = flags
        self.load = self.enter(patch.object(self.read.ctypes, 'CDLL', return_value=self.security))

    def enter(self, cm):
        value = cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)
        return value

    def executable(self, path, code):
        path.write_text('#!' + sys.executable + '\n' + code)
        path.chmod(0o755)

    def probe(self, mode, *, use_path=True, url=URL):
        self.mode.write_text(mode)
        return self.read.test_read(str(self.repo), url, 'demo', use_path)

    def test_capability_uses_actual_git_and_checks_keychain_status_without_reading_items(self):
        self.assertIsNone(self.read.require_keychain())
        self.assertEqual(self.security.method_calls, [unittest.mock.call.SecKeychainGetStatus(
            None, unittest.mock.ANY)])
        self.assertFalse((self.lib / 'operations').exists())

    def test_available_service_started_in_root_and_trusted_path_installed_helper(self):
        self.helper.rename(self.bin / self.helper.name)
        with patch.object(Path, 'cwd', return_value=Path('/')):
            self.assertIsNone(self.read.require_keychain())
        self.assertFalse((self.bin / 'operations').exists())

    def test_locked_or_absent_keychain_stops_before_transport(self):
        for flags, status, hint in ((2, 0, '解锁'), (1, 0, '读取'), (0, -25294, '钥匙串')):
            self.lock_flags, self.os_status = flags, status
            with self.subTest(flags=flags, status=status):
                result = self.probe('public')
                self.assertEqual(result['status'], 'keychain_unavailable')
                self.assertIn(hint, result['message'])
                self.assertFalse(result['readable'])
        self.assertFalse((self.lib / 'request').exists())
        self.assertFalse((self.lib / 'operations').exists())

    def test_missing_native_helper_does_not_fall_back_to_configured_helper(self):
        self.helper.unlink()
        result = self.probe('public')
        self.assertEqual(result['status'], 'keychain_unavailable')
        self.assertIn('osxkeychain', result['message'])
        self.assertFalse(result['readable'])
        self.assertFalse((self.lib / 'request').exists())

    def test_checks_the_actual_git_selected_by_the_service(self):
        other_bin, other_exec = self.tmp / 'other-bin', self.tmp / 'other-exec'
        other_bin.mkdir()
        other_exec.mkdir()
        other_git = other_bin / 'git'
        other_git.write_text(self.wrapper.read_text().replace(str(self.lib), str(other_exec)))
        other_git.chmod(0o755)
        with patch.dict(os.environ, PATH=str(other_bin) + os.pathsep + str(self.bin)):
            result = self.probe('public')
        self.assertEqual(result['status'], 'keychain_unavailable')
        self.assertIn('osxkeychain', result['message'])
        self.assertFalse((self.lib / 'request').exists())

    def test_native_helper_shadowed_by_an_untrusted_or_repository_path_is_not_run(self):
        self.helper.rename(self.bin / self.helper.name)
        shadow = self.repo / 'bin'
        shadow.mkdir()
        executable = shadow / self.helper.name
        marker = self.tmp / 'wrong-helper-ran'
        executable.write_text('#!/bin/sh\n: > ' + shlex.quote(str(marker)) + '\n')
        executable.chmod(0o755)
        for prefix in (str(shadow), 'bin'):
            with self.subTest(prefix=prefix), patch.dict(os.environ, PATH=prefix + os.pathsep + str(self.bin)):
                result = self.probe('public')
                self.assertEqual(result['status'], 'keychain_unavailable')
                self.assertFalse(marker.exists())
                self.assertFalse((self.lib / 'request').exists())

    def test_require_keychain_reports_temporary_directory_failure_safely(self):
        with patch.object(self.read.tempfile, 'TemporaryDirectory', side_effect=OSError('private-fixture-path')):
            with self.assertRaises(self.read.GitError) as error:
                self.read.require_keychain(str(self.repo))
        self.assertEqual(error.exception.code, 'keychain_unavailable')
        self.assertNotIn('private-fixture-path', error.exception.message)

    def test_unsupported_platform_never_opens_keychain_or_transport(self):
        with patch.object(self.read.sys, 'platform', 'linux'):
            result = self.probe('public')
        self.assertEqual(result['status'], 'unsupported')
        self.assertFalse(result['readable'])
        self.load.assert_not_called()
        self.assertFalse((self.lib / 'request').exists())

    def test_public_head_empty_and_no_head_are_separate_and_never_claim_account_authentication(self):
        for mode, status in [('public', 'readable'), ('many', 'readable'), ('empty', 'empty'),
                             ('dangling', 'no_head')]:
            with self.subTest(mode=mode):
                result = self.probe(mode)
                self.assertEqual(result['status'], status)
                self.assertTrue(result['readable'])
                self.assertIn('未请求', result['message'])
        self.assertFalse((self.lib / 'operations').exists())

    def test_selected_username_and_path_reach_native_get_but_never_store_or_erase(self):
        for path, mode, status in [(True, 'private', 'readable'), (False, 'stale', 'auth_or_access_denied')]:
            with self.subTest(path=path, mode=mode):
                result = self.probe(mode, use_path=path)
                self.assertEqual(result['status'], status)
                self.assertEqual(result['readable'], mode == 'private')
                if mode == 'private':
                    self.assertIn('已请求', result['message'])
                self.assertNotIn('fixture-only-raw-diagnostic', str(result))
                self.assertEqual((self.lib / 'operations').read_text().splitlines(), ['get'])
                context = (self.lib / 'context').read_text().splitlines()
                self.assertIn('username=demo', context)
                self.assertIn('protocol=https', context)
                self.assertIn('host=git.example.test', context)
                self.assertEqual('path=team/demo.git' in context, path)
                (self.lib / 'operations').unlink()

    def test_read_is_scoped_to_selected_repository_but_isolates_transport_configuration(self):
        self.home.joinpath('.gitconfig').write_text('[http]\n\tsslVerify = false\n\textraHeader = fixture\n')
        (self.repo / '.git' / 'config').write_text(
            '[core]\n\trepositoryformatversion = 0\n[fixture]\n\tonlylocal = yes\n'
            '[url "file:///unused/"]\n\tinsteadOf = https://git.example.test/\n')
        ambient = {'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'http.extraHeader',
                   'GIT_CONFIG_VALUE_0': 'ambient', 'GIT_SSL_NO_VERIFY': '1',
                   'https_proxy': 'http://not-used.example.test:9', 'GIT_TRACE': '1',
                   'GIT_EXEC_PATH': str(self.tmp / 'untrusted'), 'GIT_ALLOW_PROTOCOL': 'file'}
        with patch.dict(os.environ, ambient):
            self.assertEqual(self.probe('public')['status'], 'readable')
        seen = json.loads((self.lib / 'request').read_text())
        self.assertEqual(seen['url'], URL)
        self.assertEqual(Path(seen['cwd']).resolve(), self.repo)
        self.assertEqual(seen['username'], 'demo')
        self.assertEqual(seen['use_path'], 'true')
        self.assertNotEqual(seen['tls'], 'false')
        self.assertEqual(seen['redirects'], 'false')
        self.assertEqual(seen['prompts'], '0')
        self.assertTrue(seen['askpass'].endswith('/false'))
        self.assertEqual(seen['allowed'], 'https')
        self.assertNotEqual(seen['home'], str(self.home))
        self.assertFalse(seen['repo_config_visible'])
        self.assertEqual(seen['extra'], '')
        self.assertIsNone(seen['proxy'])
        self.assertIsNone(seen['trace'])

    def test_missing_keychain_credential_helper_failure_and_refused_retry_are_distinct(self):
        for mode, code in [('missing', 'credentials_missing'), ('denied', 'keychain_unavailable'),
                           ('repeat', 'auth_or_access_denied')]:
            with self.subTest(mode=mode):
                result = self.probe(mode)
                self.assertEqual(result['status'], code)
                self.assertFalse(result['readable'])
                self.assertNotIn('fixture-only-raw-diagnostic', str(result))
                self.assertEqual((self.lib / 'operations').read_text().splitlines(), ['get'])
                (self.lib / 'operations').unlink()

    def test_classifies_git_errors_without_returning_raw_diagnostics(self):
        for text, status in [('The requested URL returned error: 403', 'forbidden'),
                             ('Could not resolve host: bad', 'network_error'),
                             ('SSL certificate problem: untrusted', 'tls_error'),
                             ("unable to access 'https://tls.example.test/ssl/timeout.git/': "
                              'Could not resolve host: tls.example.test', 'network_error'),
                             ('Operation timed out', 'timeout'),
                             ("repository 'synthetic' not found", 'auth_or_access_denied'),
                             ('unexpected diagnostic', 'read_error')]:
            with self.subTest(status=status):
                (self.lib / 'diagnostic').write_text('fatal: ' + text + ' fixture-only-raw-diagnostic')
                result = self.probe('diagnostic')
                self.assertEqual(result['status'], status)
                self.assertFalse(result['readable'])
                self.assertNotIn('fixture-only-raw-diagnostic', str(result))

    def test_binding_needs_writable_keychain_but_read_only_probe_does_not(self):
        self.lock_flags = 3
        with self.assertRaises(self.read.GitError) as exc:
            self.read.require_keychain(str(self.repo))
        self.assertIn('写', exc.exception.message)
        self.assertTrue(self.probe('public')['readable'])

    def test_server_diagnostic_or_host_text_cannot_confuse_tls_and_authentication(self):
        self.assertEqual(self.read._failure(b"fatal: unable to access 'https://x.example/a': SSL CA certificate not found"), 'tls_error')
        self.assertEqual(self.read._failure(b"fatal: unable to access 'https://tls.example/timeout': Could not resolve host: tls.example"), 'network_error')

    def test_unsafe_or_mismatched_url_never_starts_transport(self):
        for url in ('ssh://git.example.test/team/demo', 'https://demo:fixture@git.example.test/team/demo',
                    'https://another@git.example.test/team/demo', 'https://[2001:db8::1]/team/demo'):
            with self.subTest(url=url):
                result = self.probe('public', url=url)
                self.assertFalse(result['readable'])
                self.assertNotIn('fixture', str(result))
        self.assertFalse((self.lib / 'request').exists())

    def test_timeout_stops_the_remote_helper_and_its_child(self):
        with patch.object(self.read, '_READ_TIMEOUT', 1):
            result = self.probe('hang')
        self.assertEqual(result['status'], 'timeout')
        pid = (self.lib / 'pid').read_text()
        for _ in range(30):
            proc = subprocess.run(['ps', '-p', pid, '-o', 'stat='], stdout=subprocess.PIPE)
            if proc.returncode != 0 or proc.stdout.strip().startswith(b'Z'):
                break
            time.sleep(.05)
        else:
            self.fail('read probe left its transport child running')


if __name__ == '__main__':
    unittest.main()
