"""Use only disposable Git repositories/configs and a simulated keychain."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'bindconsole'))
try:
    import bindkit_git as feature
except ImportError:
    feature = None


class GitBindingTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(feature, 'Git remote management is not installed')
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        env = {'HOME': str(self.home), 'XDG_CONFIG_HOME': str(self.home / 'xdg'),
               'GIT_CONFIG_NOSYSTEM': '1', 'PATH': os.environ['PATH'], 'LC_ALL': 'C'}
        self.stack = self.enter(patch.dict(os.environ, env, clear=True))
        self.repo = self.home / 'two remotes'
        self.git('init', '-q', str(self.repo), cwd=self.home)
        self.git('remote', 'add', 'origin', 'https://github.com/example/default.git')
        self.url = 'https://code.example/team/app.git'
        self.git('remote', 'add', 'office', self.url)
        self.git('config', '--global', '--add', 'credential.helper', 'manager')
        self.runtime = self.home / 'console'
        self.manager = feature.GitRemotes(self.runtime)
        self.enter(patch.object(feature, 'require_keychain'))
        self.enter(patch.object(feature, 'is_macos', return_value=True))
        self.rid = self.call('POST', ['repos'], path=str(self.repo))['id']

    def enter(self, manager):
        result = manager.__enter__()
        self.addCleanup(manager.__exit__, None, None, None)
        return result

    def git(self, *args, cwd=None):
        return subprocess.run(['git', *args], cwd=cwd or self.repo, check=True,
                              capture_output=True, text=True).stdout

    def call(self, method, parts, **body):
        return self.manager.request(method, parts, body, 'session-A')

    def preview(self, remote='office', username='work-user', mode=False, direction='fetch'):
        return self.call('POST', ['preview'], repo_id=self.rid, remote=remote, direction=direction,
                         index=0, username=username, use_http_path=mode)

    def bind(self, **opts):
        return self.call('POST', ['bind'], preview_id=self.preview(**opts)['preview_id'])['bindings'][-1]

    def unbind(self, bid):
        return self.call('POST', ['unbind'], repo_id=self.rid, binding_id=bid)

    def configs(self):
        return self.git('config', '--local', '--no-includes', '--null', '--list')

    def test_preview_explicit_targets_idempotence_and_rollback_without_touching_github(self):
        global_before = (self.home / '.gitconfig').read_bytes()
        before = self.configs()
        p = self.preview()
        self.assertEqual(set(p['affected']), {'office · fetch', 'office · push'})
        self.assertEqual(self.configs(), before)
        b = self.bind()
        self.assertEqual(self.git('config', '--get-all', 'credential.' + self.url + '.helper'), '\nosxkeychain\n')
        self.assertEqual(self.git('config', '--get-urlmatch', 'credential.username', self.url).strip(), 'work-user')
        self.assertEqual(self.git('config', '--get-urlmatch', 'credential.helper',
                                  'https://github.com/example/default.git').strip(), 'manager')
        self.assertIn('ls-remote', b['login_command'])
        self.assertIn('GIT_TERMINAL_PROMPT=0', b['verify_command'])
        after = self.configs()
        self.assertEqual(self.bind()['id'], b['id'])
        self.assertEqual(self.configs(), after)
        self.assertFalse(self.unbind(b['id'])['bindings'])
        self.unbind(b['id'])
        self.assertEqual(self.configs(), before)
        self.assertEqual((self.home / '.gitconfig').read_bytes(), global_before)

    def test_explicit_push_and_stale_preview(self):
        dest = 'https://push.example/team/app.git'
        self.git('remote', 'set-url', '--add', '--push', 'office', dest)
        p = self.preview()
        self.assertEqual(p['affected'], ['office · fetch'])
        self.git('remote', 'set-url', 'office', 'https://new.example/team/app.git')
        before = self.configs()
        with self.assertRaises(feature.GitError):
            self.call('POST', ['bind'], preview_id=p['preview_id'])
        self.assertEqual(self.configs(), before)
        p = self.preview(direction='push')
        self.assertEqual(p['affected'], ['office · push'])
        self.assertIn(dest, p['login_command'])
        self.assertNotIn('new.example', p['login_command'])
        self.call('POST', ['bind'], preview_id=p['preview_id'])

    def test_git_matches_components_and_refuses_ambiguous_aliases_or_prefix_paths(self):
        for name, url in [('same', self.url), ('nested', self.url + '/nested'),
                          ('defaultport', self.url.replace('.example/', '.example:443/'))]:
            with self.subTest(name=name):
                self.git('remote', 'add', name, url)
                before = self.configs()
                with self.assertRaises(feature.GitError): self.preview()
                self.assertEqual(self.configs(), before)
                self.git('remote', 'remove', name)
        for name, url in [('otherport', self.url.replace('.example/', '.example:8443/')),
                          ('otherpath', self.url + 's'), ('otherhost', self.url.replace('code.', 'mycode.'))]:
            self.git('remote', 'add', name, url)
        self.assertEqual(len(self.preview()['affected']), 2)

    def test_same_host_distinct_accounts_and_path_tokens(self):
        second = 'https://code.example/team/second.git'
        self.git('remote', 'add', 'second', second)
        b = self.bind(mode=True)
        other = self.bind(remote='second', username='another', mode=True)
        self.assertEqual(self.git('config', '--get-urlmatch', 'credential.username', second).strip(), 'another')
        self.assertEqual(self.git('config', '--get-urlmatch', 'credential.username', self.url).strip(), b['username'])
        self.unbind(other['id'])
        with self.assertRaises(feature.GitError): self.preview(remote='second', mode=False)
        self.bind(remote='second', mode=True)
        for target in (self.url, second):
            self.assertEqual(self.git('config', '--get-urlmatch', 'credential.useHttpPath', target).strip(), 'true')

    def test_helper_order_include_and_unrelated_user_changes_preserved(self):
        include = self.home / 'company.gitconfig'
        self.git('config', '--file', str(include), '--add', 'credential.helper', '!synthetic masked helper')
        self.git('config', '--local', 'include.path', str(include))
        key = 'credential.' + self.url + '.helper'
        for helper in ('cache', 'manager'):
            self.git('config', '--local', '--add', key, helper)
        before, original = self.configs(), include.read_bytes()
        b = self.bind()
        self.assertEqual(self.git('config', '--local', '--get-all', key).splitlines(),
                         ['cache', 'manager', '', 'osxkeychain'])
        self.git('config', '--local', 'example.after', 'keep')
        self.unbind(b['id'])
        self.assertEqual(self.configs(), before + 'example.after\nkeep\x00')
        self.assertEqual(include.read_bytes(), original)
        self.assertNotIn('masked helper', (self.runtime / 'git-remotes.json').read_text())

    def test_modified_rule_shows_safe_diff_and_stops(self):
        b = self.bind()
        sentinel = 'synthetic-sensitive-helper-argument'
        self.git('config', '--add', 'credential.' + self.url + '.helper', '! ' + sentinel)
        before = self.configs()
        with self.assertRaises(feature.GitError) as err: self.unbind(b['id'])
        self.assertEqual(err.exception.status, 409)
        self.assertIn('helper', err.exception.message)
        self.assertIn('当前', err.exception.message)
        public = json.dumps(self.call('GET', ['repos', self.rid]), ensure_ascii=False)
        self.assertNotIn(sentinel, str(err.exception) + public + (self.runtime / 'git-remotes.json').read_text())
        self.assertEqual(self.configs(), before)

    def test_overrides_between_reset_and_helper_are_not_replaced_or_run(self):
        cfg = self.repo / '.git/config'
        with cfg.open('a') as stream:
            stream.write('[credential "' + self.url + '"]\n helper =\n[credential]\n helper = manager\n'
                         '[credential "' + self.url + '"]\n helper = osxkeychain\n')
        original = cfg.read_bytes()
        with self.assertRaises(feature.GitError): self.preview()
        self.assertEqual(cfg.read_bytes(), original)

    def test_unsupported_selections_and_consumed_confirmation_never_write(self):
        p = self.preview()
        b = self.call('POST', ['bind'], preview_id=p['preview_id'])['bindings'][0]
        self.assertEqual(self.call('POST', ['bind'], preview_id=p['preview_id'])['bindings'][0]['id'], b['id'])
        self.unbind(b['id'])
        before = self.configs()
        with self.assertRaises(feature.GitError): self.call('POST', ['bind'], preview_id=p['preview_id'])
        self.assertEqual(self.configs(), before)
        self.git('config', '--add', 'remote.office.pushurl', 'https://push.example/team/one.git')
        self.git('config', '--add', 'remote.office.pushurl', 'https://push.example/team/two.git')
        before = self.configs()
        for direction in ('fetch', 'push'):
            with self.assertRaises(feature.GitError): self.preview(direction=direction)
            self.assertEqual(self.configs(), before)
        self.git('config', '--unset-all', 'remote.office.pushurl')
        self.git('remote', 'set-url', 'office', 'ssh://git@code.example/team/app.git')
        before = self.configs()
        with self.assertRaises(feature.GitError): self.preview()
        self.assertEqual(self.configs(), before)
        self.git('remote', 'set-url', 'office', self.url)
        self.git('config', '--global', 'url.https://rewrite.example/.insteadOf', 'https://code.example/')
        before = self.configs()
        with self.assertRaises(feature.GitError): self.preview()
        self.assertEqual(self.configs(), before)

    def test_partial_write_or_metadata_failure_restores_only_this_operation(self):
        before = self.configs()
        actual_git = feature.git
        def fail_third(repo, *args, **kwargs):
            if '--add' in args and args[-1] == 'work-user':
                raise feature.GitError('GIT_FAILED', '模拟写入失败')
            return actual_git(repo, *args, **kwargs)
        p = self.preview()
        with patch.object(feature, 'git', side_effect=fail_third):
            with self.assertRaises(feature.GitError):
                self.call('POST', ['bind'], preview_id=p['preview_id'])
        self.assertEqual(self.configs(), before)
        b = self.bind()
        after = self.configs()
        with patch.object(feature, '_atomic_write_json', side_effect=OSError()):
            with self.assertRaises(feature.GitError): self.unbind(b['id'])
        self.assertEqual(self.configs(), after)

    def test_previous_account_values_remain_only_in_original_config(self):
        key = 'credential.' + self.url + '.username'
        previous = 'personal-legacy-account'
        self.git('config', '--local', key, previous)
        b = self.bind()
        self.assertNotIn(previous, (self.runtime / 'git-remotes.json').read_text())
        self.git('config', '--local', '--unset-all', '--fixed-value', key, 'work-user')
        with self.assertRaises(feature.GitError) as error: self.unbind(b['id'])
        self.assertNotIn(previous, error.exception.message)
        self.git('config', '--local', '--add', key, 'work-user')
        self.unbind(b['id'])
        self.assertEqual(self.git('config', '--local', '--get-all', key).strip(), previous)

    def test_curl_netrc_cannot_silently_override_the_chosen_account(self):
        path = self.home / '.netrc'
        path.write_text('default login unrelated password synthetic-only\n')
        path.chmod(0o600)
        cfg = self.configs()
        with self.assertRaises(feature.GitError) as exc: self.preview()
        self.assertIn('netrc', exc.exception.message)
        self.assertEqual(self.configs(), cfg)
        self.assertNotIn('synthetic-only', str(exc.exception))

    def test_unsafe_local_original_is_never_serialized(self):
        sentinel = 'synthetic-sensitive-original'
        self.git('config', '--add', 'credential.' + self.url + '.helper', '!echo ' + sentinel)
        before = self.configs()
        with self.assertRaises(feature.GitError) as err: self.preview()
        self.assertNotIn(sentinel, err.exception.message + (self.runtime / 'git-remotes.json').read_text())
        self.assertEqual(self.configs(), before)

    def test_linked_worktree_shares_config_and_detects_its_private_override(self):
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'core.hooksPath=/dev/null',
                 'commit', '--allow-empty', '-qm', 'fixture')
        linked = self.home / 'linked'
        self.git('worktree', 'add', '-q', '-b', 'fixture-linked', str(linked))
        p = self.preview()
        self.assertEqual(set(p['worktrees']), {str(self.repo), str(linked)})
        self.git('config', 'extensions.worktreeConfig', 'true')
        self.git('config', '--worktree', '--add', 'credential.helper', 'manager', cwd=linked)
        before = self.configs()
        with self.assertRaises(feature.GitError): self.call('POST', ['bind'], preview_id=p['preview_id'])
        self.assertEqual(self.configs(), before)
        self.assertFalse(self.call('GET', ['repos', self.rid])['bindings'])

    def test_separate_clone_cannot_mix_path_and_host_token_for_same_account(self):
        self.bind(mode=True)
        other = self.home / 'other-clone'
        self.git('init', '-q', '--template=', str(other), cwd=self.home)
        self.git('remote', 'add', 'office', 'https://code.example/team/second.git', cwd=other)
        self.rid = self.call('POST', ['repos'], path=str(other))['id']
        with self.assertRaises(feature.GitError): self.preview(mode=False)
        self.assertEqual(self.bind(mode=True)['username'], 'work-user')

    def test_preserves_unselected_keychain_lookup_with_unknown_account(self):
        self.git('config', '--global', 'credential.helper', 'osxkeychain')
        self.git('remote', 'set-url', 'origin', 'https://code.example/team/default.git')
        original = self.configs()
        with self.assertRaises(feature.GitError): self.preview()
        self.assertEqual(self.configs(), original)
        self.git('config', '--global', 'credential.https://code.example/team/default.git.username', 'personal')
        self.bind()

    def test_change_of_helper_order_backend_and_env_cannot_be_hidden_by_read_probe(self):
        for key, value in [('credential.helper', 'store'),
                           ('url.https://elsewhere.example/.insteadOf', 'https://code.example/'),
                           ('http.https://code.example/.extraHeader', 'Authorization: synthetic-only')]:
            with self.subTest(key=key):
                with patch.dict(os.environ, {'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': key, 'GIT_CONFIG_VALUE_0': value}):
                    with self.assertRaises(feature.GitError): self.preview()
        self.git('config', '--global', 'http.https://code.example/.extraHeader', 'Authorization: synthetic-only')
        with self.assertRaises(feature.GitError): self.preview()

    def test_metadata_corruption_conflicts_without_echo_or_execution(self):
        b = self.bind()
        path = self.runtime / 'git-remotes.json'
        original = json.loads(path.read_text())
        for field, value in [('url', 'https://user:private-fixture@host.example/project'),
                             ('username', 'ghp_private-fixture'), ('add', {'helper': ['!private-fixture']})]:
            state = json.loads(json.dumps(original))
            state['bindings'][b['id']][field] = value
            path.write_text(json.dumps(state))
            with self.assertRaises(feature.GitError) as err: self.call('GET', ['repos', self.rid])
            self.assertNotIn('private-fixture', str(err.exception))

    def test_deny_other_session_recheck_platform_and_inventory_before_probe(self):
        p = self.preview()
        with self.assertRaises(feature.GitError):
            self.manager.request('POST', ['bind'], {'preview_id': p['preview_id']}, 'other-session')
        with patch.object(feature, 'is_macos', return_value=False):
            with self.assertRaises(feature.GitError): self.call('POST', ['bind'], preview_id=p['preview_id'])
        b = self.bind()
        self.git('remote', 'set-url', 'office', 'ssh://git@other.example/repo.git')
        with patch.object(feature, 'test_read') as probe:
            with self.assertRaises(feature.GitError):
                self.call('POST', ['test'], repo_id=self.rid, binding_id=b['id'])
            probe.assert_not_called()
        self.assertFalse(self.unbind(b['id'])['bindings'])  # owned rules still removable

if __name__ == '__main__':
    unittest.main()
