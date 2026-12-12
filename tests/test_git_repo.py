import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

MODULES = Path(__file__).resolve().parents[1] / 'bindconsole'
sys.path.insert(0, str(MODULES))
import bindkit_git_repo as repo_api


class GitRepoTests(unittest.TestCase):
    def setUp(self):
        self.api = repo_api
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.repo = self.home / 'project one'
        env = patch.dict(os.environ, {'PATH': os.environ['PATH'], 'HOME': str(self.home),
                                      'XDG_CONFIG_HOME': str(self.home / 'xdg'),
                                      'GIT_CONFIG_NOSYSTEM': '1', 'LC_ALL': 'C'}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.command('init', '-q', str(self.repo), cwd=self.home)

    def command(self, *args, cwd=None):
        return subprocess.run(['git', *args], cwd=cwd or self.repo, stdin=subprocess.DEVNULL,
                              capture_output=True, check=True).stdout

    def config(self, key, value, *options):
        self.command('config', *options, key, value)

    def targets(self, name='origin', path=None):
        return next(row['targets'] for row in self.api.inspect_repo(path or self.repo)['remotes']
                    if row['name'] == name)

    def test_distinct_fetch_and_push_keep_port_and_user(self):
        fetch = 'https://fetch-user@code.example:8443/team/project.git'
        push = 'https://push-user@code.example:9443/writers/project.git'
        self.config('remote.up.stream.url', fetch)
        self.config('remote.up.stream.pushurl', push)
        inventory = self.api.inspect_repo(str(self.repo) + '/.')
        self.assertEqual(inventory['path'], str(self.repo))
        self.assertEqual(inventory['common'], str(self.repo / '.git'))
        self.assertEqual(inventory['worktrees'], [str(self.repo)])
        targets = inventory['remotes'][0]['targets']
        self.assertEqual([(x['direction'], x['index'], x['protocol'], x['url'], x['supported'], x['opaque'])
                          for x in targets],
                         [('fetch', 0, 'https', fetch, True, False),
                          ('push', 0, 'https', push, True, False)])

    def test_only_accepts_an_explicit_checkout_root(self):
        child = self.repo / 'nested'
        child.mkdir()
        bare = self.home / 'bare'
        self.command('init', '-q', '--bare', str(bare))
        invalid = [child, self.repo / '.git', bare, self.home, 'relative', '~/repo', None, 5, '']
        with patch.dict(os.environ, {'GIT_DIR': str(self.repo / '.git'), 'GIT_WORK_TREE': str(self.repo)}):
            for path in invalid:
                with self.subTest(path=path), self.assertRaises(self.api.GitError):
                    self.api.inspect_repo(path)

    def test_private_local_paths_are_rejected_before_git_and_serialize_no_values(self):
        paths = [self.home / 'ghp_FixtureOnly' / 'work', self.home / 'https:' / 'code.example' / 'project',
                 self.home / 'token=FixtureOnly', self.home / 'name\nFixtureOnly', self.home / 'parent:dir' / 'work']
        with patch.object(self.api, 'git') as run:
            for p in paths:
                (p / '.git').mkdir(parents=True)
                with self.subTest(p=p), self.assertRaises(self.api.GitError) as err:
                    self.api.inspect_repo(p)
                self.assertNotIn('FixtureOnly', str(err.exception))
            run.assert_not_called()
        allowed = str(self.home / 'repository that has moved')
        self.assertEqual(self.api.safe_repo_path(allowed), allowed)

    def test_resolve_git_ignores_relative_path_and_rejects_a_repo_candidate(self):
        good = Path(shutil.which('git')).resolve()
        tools = self.repo / 'tools'
        tools.mkdir()
        (tools / 'git').symlink_to(good)
        with patch.dict(os.environ, {'PATH': str(tools) + os.pathsep + os.environ['PATH']}):
            with self.assertRaises(self.api.GitError):
                self.api.resolve_git(self.repo)
        with patch.dict(os.environ, {'PATH': './tools' + os.pathsep + os.environ['PATH']}):
            self.assertEqual(self.api.resolve_git(self.repo), str(good))
        with patch.dict(os.environ, {'PATH': './tools'}):
            with self.assertRaises(self.api.GitError):
                self.api.resolve_git(self.repo)

    def test_linked_worktree_reports_common_directory_and_all_checkouts(self):
        # An unborn linked worktree can be constructed without commits, indexes or a network.
        linked = self.home / 'linked project'
        linked.mkdir()
        admin = self.repo / '.git' / 'worktrees' / 'linked'
        admin.mkdir(parents=True)
        (admin / 'gitdir').write_text(str(linked / '.git') + '\n')
        (admin / 'commondir').write_text('../..\n')
        (admin / 'HEAD').write_text('ref: refs/heads/linked\n')
        (linked / '.git').write_text('gitdir: ' + str(admin) + '\n')
        self.config('extensions.worktreeConfig', 'true')
        url = 'https://linked.example/team/project.git'
        self.command('config', '--worktree', 'remote.linked.url', url, cwd=linked)
        inventory = self.api.inspect_repo(linked)
        self.assertEqual(inventory['common'], str(self.repo / '.git'))
        self.assertEqual(set(inventory['worktrees']), {str(self.repo), str(linked)})
        self.assertEqual([t['url'] for t in inventory['remotes'][0]['targets']], [url, url])
        self.assertFalse(self.api.inspect_repo(self.repo)['remotes'])

    def test_separate_git_directory_still_reports_the_selected_main_worktree(self):
        checkout, store = self.home / 'separate checkout', self.home / 'metadata'
        self.command('init', '-q', '--separate-git-dir', str(store), str(checkout), cwd=self.home)
        inventory = self.api.inspect_repo(checkout)
        self.assertEqual(inventory['common'], str(store))
        self.assertEqual(inventory['worktrees'], [str(checkout)])

    def test_missing_inventory_features_explain_git_version(self):
        real = self.api.git
        for unsupported in ('rev-parse', 'worktree'):
            def older_git(repo, *args, **kwargs):
                if args[0] == unsupported:
                    return subprocess.CompletedProcess([], 129, '', '')
                if args == ('--version',):
                    return subprocess.CompletedProcess([], 0, 'git version 2.30.2\n', '')
                return real(repo, *args, **kwargs)
            with self.subTest(command=unsupported), patch.object(self.api, 'git', side_effect=older_git):
                with self.assertRaises(self.api.GitError) as err:
                    self.api.inspect_repo(self.repo)
                self.assertEqual(err.exception.code, 'GIT_VERSION_UNSUPPORTED')
                self.assertIn('2.36', err.exception.message)

    def test_remote_names_can_use_safe_groups_and_reject_private_or_invalid_ref_names(self):
        name = '_upstream/work-project'
        self.config('remote.' + name + '.url', 'https://code.example/team/project.git')
        self.assertEqual(self.api.safe_remote_name(name), name)
        self.assertTrue(all(t['supported'] for t in self.targets(name)))
        for name in ('foo..bar', 'foo.lock', 'a/-leading', 'a/', '.x', 'ghp_SyntheticOnly', 'foo\nbar'):
            with self.subTest(name=name), self.assertRaises(self.api.GitError):
                self.api.safe_remote_name(name)

    def test_conditional_includes_and_push_rewrite_are_observed(self):
        url = 'https://read.example/team/project.git'
        push = 'https://write.example/team/project.git'
        included = self.home / 'rules'
        self.command('config', '--file', str(included), 'url.https://write.example/.pushInsteadOf',
                     'https://read.example/')
        self.config('includeIf.gitdir:' + str(self.repo / '.git') + '.path', str(included), '--global')
        self.config('remote.origin.url', url)
        fetch_target, push_target = self.targets()
        self.assertTrue(fetch_target['supported'])
        self.assertFalse(push_target['supported'])
        self.assertEqual(push_target['url'], push)
        self.assertFalse(push_target['opaque'])
        self.config('remote.origin.pushurl', push)
        self.assertTrue(all(t['supported'] for t in self.targets()))

    def test_identity_rewrite_is_also_identified(self):
        self.config('remote.origin.url', 'https://code.example/team/repo')
        self.config('url.https://code.example/.insteadOf', 'https://code.example/', '--global')
        self.assertFalse(any(t['supported'] for t in self.targets()))

    def test_multi_url_and_transport_overrides_do_not_bind(self):
        urls = ['https://one.example/team/project.git', 'https://two.example/team/project.git']
        self.config('remote.origin.url', urls[0])
        self.config('remote.origin.url', urls[1], '--add')
        result = self.targets()
        self.assertEqual([t['url'] for t in result if t['direction'] == 'fetch'], urls)
        self.assertEqual([t['url'] for t in result if t['direction'] == 'push'], urls)
        self.assertFalse(any(t['supported'] for t in result))
        self.config('remote.another.url', urls[0])
        self.config('remote.another.vcs', 'synthetic-transport', '--global')
        self.assertTrue(all(not t['supported'] and t['opaque'] for t in self.targets('another')))
        self.config('remote.split.url', urls[0])
        for url in urls:
            self.config('remote.split.pushurl', url, '--add')
        split = self.targets('split')
        self.assertEqual(len(split), 3)
        self.assertFalse(any(t['supported'] for t in split))
        self.assertIn('多个', split[0]['reason'])

    def test_legacy_remote_can_shadow_a_config_remote(self):
        self.config('remote.origin.url', 'https://code.example/team/project.git')
        for old_dir in ('remotes', 'branches'):
            with self.subTest(old_dir=old_dir):
                folder = self.repo / '.git' / old_dir
                folder.mkdir(exist_ok=True)
                old = folder / 'ghp_SyntheticLegacyName'
                old.write_text('URL: https://code.example/team/project.git\n')
                rows = self.api.inspect_repo(self.repo)['remotes']
                self.assertTrue(any(t['opaque'] and not t['supported'] for r in rows for t in r['targets']))
                self.assertNotIn(old.name, json.dumps(rows))
                old.unlink()

    def test_included_remote_proxy_is_not_executed_or_echoed(self):
        self.config('remote.origin.url', 'https://code.example/team/repo')
        included = self.home / 'included'
        self.command('config', '--file', str(included), 'remote.origin.proxy', 'https://user:fixture@proxy.invalid')
        self.config('include.path', str(included))
        ts = self.targets()
        self.assertTrue(all(not t['supported'] and t['opaque'] for t in ts))
        self.assertNotIn('fixture', json.dumps(ts))

    def test_hidden_url_or_name_never_leaks_to_inventory_or_subprocess_arguments(self):
        marker = 'ghp_SyntheticPrivateFixture'
        addresses = ['https://' + marker + '@code.example/team/r',
                     'https://user:' + marker + '@code.example/team/r',
                     'https://code.example/team/' + marker,
                     'https://' + marker + '.example/team/r',
                     'https://code.example/team/r?' + marker,
                     'https://code.example/team/r#' + marker,
                     'https://code.example/team/r\n' + marker,
                     'https://code.example/team/%67%68%70_r']
        for i, url in enumerate(addresses):
            self.config('remote.r%d.url' % i, url)
        self.config('remote.' + marker + '.url', 'https://code.example/team/r')
        calls = []
        real = subprocess.run

        def recording_run(args, **kwargs):
            calls.append(list(args))
            return real(args, **kwargs)

        with patch.object(self.api.subprocess, 'run', side_effect=recording_run):
            remotes = self.api.inspect_repo(self.repo)['remotes']
        rendered = json.dumps(remotes)
        self.assertEqual(len(remotes), len(addresses) + 1)
        self.assertNotIn(marker, rendered)
        self.assertNotIn(marker, str(calls))
        self.assertNotIn('%67', rendered)
        self.assertTrue(all(not t['supported'] and t['opaque'] for r in remotes for t in r['targets']))

    def test_unsafe_raw_or_rewritten_value_is_hidden(self):
        marker = 'glpat-SyntheticFixture'
        self.config('remote.rewritten.url', 'alias:team/repo')
        self.config('url.https://' + marker + '@code.example/.insteadOf', 'alias:')
        self.config('remote.raw.url', 'https://' + marker + '@read.example/team/repo')
        self.config('url.https://write.example/.insteadOf', 'https://' + marker + '@read.example/')
        remotes = self.api.inspect_repo(self.repo)['remotes']
        self.assertNotIn(marker, json.dumps(remotes))
        self.assertTrue(all(not t['supported'] and t['opaque'] for row in remotes for t in row['targets']))

    def test_ssh_transports_and_http_can_be_bound_but_secrets_stay_hidden(self):
        for i, url in enumerate(['git@code.example:group/repo.git', 'ssh://git@code.example:2222/group/repo',
                                 'ssh+git://code.example/group/repo']):
            self.config('remote.r%d.url' % i, url)
        for row in self.api.inspect_repo(self.repo)['remotes']:
            for t in row['targets']:
                self.assertEqual(t['protocol'], 'ssh')
                self.assertEqual(t['reason'], '')
                self.assertTrue(t['supported'])
                self.assertFalse(t['opaque'])
        self.config('remote.plain.url', 'http://dev@code.example/team/git.git')
        self.assertTrue(all(t['supported'] and t['protocol'] == 'http' for t in self.targets('plain')))
        self.config('remote.mask.url', 'git@code.example:team/repo?ghp_SyntheticOnly')
        self.assertTrue(all(t['protocol'] == 'ssh' and t['opaque'] and not t['supported']
                            and 'Synthetic' not in t['url'] for t in self.targets('mask')))

    def test_ipv6_can_be_listed_but_cannot_be_used_with_osxkeychain(self):
        url = 'https://[2001:db8::1]:8443/team/repo'
        self.config('remote.origin.url', url)
        for t in self.targets():
            self.assertEqual((t['url'], t['protocol']), (url, 'https'))
            self.assertFalse(t['supported'])
            self.assertIn('IPv6', t['reason'])
        with self.assertRaises(self.api.GitError):
            self.api.safe_https(url)

    def test_static_git_errors_and_environment_ignore_git_injections(self):
        url = 'https://code.example/team/repo'
        self.config('remote.origin.url', url, '--global')
        self.config('bindkit.fixture', 'synthetic\r\nline')
        trace = self.home / 'trace'
        with patch.dict(os.environ, {'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'remote.injected.url',
                                    'GIT_CONFIG_VALUE_0': 'https://injected.example/o/r',
                                    'GIT_DIR': '/nonexistent/fixture', 'GIT_TRACE': str(trace),
                                    'GIT_CONFIG_GLOBAL': str(self.home / 'nonexistent')}):
            self.assertEqual([r['name'] for r in self.api.inspect_repo(self.repo)['remotes']], ['origin'])
            p = self.api.git(self.repo, 'config', '-z', '--get', 'bindkit.fixture')
            self.assertEqual(p.stdout, 'synthetic\r\nline\0')
        self.assertFalse(trace.exists())
        with self.assertRaises(self.api.GitError) as failure:
            self.api.git(self.repo, 'config', '--definitely-absent-fixture-option')
        self.assertEqual(str(failure.exception), failure.exception.message)
        self.assertNotIn('fixture', str(failure.exception))
        p = self.api.git(self.repo, 'config', '--definitely-absent-fixture-option', check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual((p.stdout, p.stderr), ('', ''))

    def test_network_boundary_validates_user_host_port_path_and_secrets(self):
        for url in ('https://code.example/GitLab/repository.git',
                    'https://svc.bot@code.example:8443/my-group/project',
                    'https://192.0.2.1:443/org/project.git'):
            self.assertEqual(self.api.safe_https(url), url)
        for value in (None, 'https://code.example:0/o/r', 'https://code.example:/o/r',
                      'https://-bad.example/org/r', 'https://code.example/a/../r',
                      'https://code.example/a//r', 'https://code.example/a%2fr',
                      'https://alice:passwd@code.example/o/r', 'https://code.example/o/r?',
                      'https://code.example/o/r#', 'https://code.example/o/r\r',
                      'https://code.example/o/abcdef0123456789abcdef0123456789',
                      'https://code.example/o/github_pat_synthetic',
                      'https://code.example/o/aHgz9KLq_DEMO9WcW-k3eqK9a-9PWK',
                      'https://127.1/o/r', 'https://0177.0.0.1/o/r', 'https://0x7f.0.0.1/o/r',
                      'http://plain.example/r', 'ssh://git@code.example/o/r'):
            with self.subTest(value=value), self.assertRaises(self.api.GitError):
                self.api.safe_https(value)
        for user in ('alice', 'svc.bot-1', 'user+automation@example.org'):
            self.assertEqual(self.api.safe_username(user), user)
        for user in (None, '', 'bad user', 'alice\n', 'alice:pass', 'glpat-synthetic',
                     'user@@example', 'abcdef0123456789abcdef0123456789'):
            with self.subTest(user=user), self.assertRaises(self.api.GitError):
                self.api.safe_username(user)


if __name__ == '__main__':
    unittest.main()
