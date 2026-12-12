"""Repository-local Git credential rules. Passwords live only in the OS keychain."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import sys
import time
from urllib.parse import urlsplit

from bindkit_console import _atomic_write_json
from bindkit_git_repo import (GitError, account_target, git, inspect_repo, safe_web, safe_remote_name,
                              safe_repo_path, safe_username, site_address, ssh_destination)
from bindkit_git_read import require_keychain, store_web, test_read, test_ssh
from bindkit_git_ssh import ssh_command, store_password

FIELDS = ('helper', 'username', 'usehttppath')
KNOWN_HELPERS = {'', 'osxkeychain', 'manager', 'manager-core', 'cache', 'store', 'libsecret', 'wincred', 'oauth'}
BOOLS = {'true', 'false', 'yes', 'no', 'on', 'off', '0', '1'}
PLATFORM_MESSAGE = '绑定仅在本机 macOS 用户下生效。远程机器和云端 Codex 不会继承本机钥匙串。'


def is_macos():
    return sys.platform == 'darwin'


def _conflict(message):
    return GitError('GIT_CONFIG_CONFLICT', message, 409)


def _context(url):
    # Git's credential_format percent-encodes this reserved character after parsing user/path.
    # Our supported URL alphabet otherwise consists of unreserved characters and delimiters.
    return url.replace('+', '%2B')


def _config_values(repo, url):
    """Read only the three primary-file keys; includes never become rollback data."""
    result = {}
    for field in FIELDS:
        r = git(repo, 'config', '--local', '--no-includes', '-z', '--get-all',
                'credential.' + _context(url) + '.' + field, check=False)
        if r.returncode not in (0, 1):
            raise _conflict('无法读取仓库 local 配置，请检查 Git 版本、配置和权限。')
        result[field] = r.stdout.split('\0')[:-1]
    return result


def _additions(before, username, by_path):
    desired = {'helper': ['', 'osxkeychain'], 'username': [username],
               'usehttppath': ['true' if by_path else 'false']}
    additions = {}
    for field, tail in desired.items():
        old = before[field]
        # Refuse unknown helper arguments even for a digest. They can carry secrets.
        for value in old:
            if field == 'helper' and value not in KNOWN_HELPERS or field == 'usehttppath' and value.lower() not in BOOLS:
                raise _conflict('已有目标专用的 %s 值无法安全保存和恢复，已保留原配置。' % field)
            if field == 'username':
                try:
                    safe_username(value)
                except GitError:
                    raise _conflict('已有目标专用的 username 无法安全保存，已保留原配置。') from None
        if old[-len(tail):] == tail:
            additions[field] = []
        elif field == 'helper' and old[-1:] == ['']:
            additions[field] = ['osxkeychain']
        else:
            additions[field] = tail
        if set(old).intersection(additions[field]):
            raise _conflict('已有 %s 的重复值，无法只撤销新增项。已保留原配置。' % field)
    return additions


def _expect(current, expected):
    for field in FIELDS:
        if current[field] != expected[field]:
            raise _conflict('%s 在操作期间发生变化（预期 %d 项，当前 %d 项）。已停止，请在本机核对。' %
                            (field, len(expected[field]), len(current[field])))


def _applies(repo, scope, url, cache, *, strict=False, http=False):
    """Ask Git's URL matcher, using a unique marker and no credential operation."""
    url = url if http else _context(url)
    if not scope:
        return True
    if (scope, url) not in cache:
        try:
            # Historical partial patterns and untrusted subsections must never reach argv.
            candidate = re.sub('%2b', '+', scope, flags=re.I)
            safe_web(candidate if urlsplit(candidate).path.strip('/') else candidate.rstrip('/') + '/probe.git')
        except (GitError, ValueError):
            if strict:
                raise _conflict('存在无法安全解释的凭据 URL 模式，不能证明其他账号不受影响。') from None
            return True  # cannot rule out a match
        key = 'm' + secrets.token_hex(8)
        r = git(repo, '-c', 'bindkitmatch.' + scope + '.' + key + '=yes', 'config',
                '--get-urlmatch', 'bindkitmatch.' + key, url, check=False)
        if r.returncode not in (0, 1):
            raise _conflict('当前 Git 无法验证 URL 的凭据匹配范围。')
        cache[scope, url] = r.returncode == 0
    return cache[scope, url]


def _config_order(info, url, cache):
    """Credential callbacks collect matching settings in file order, including includes.
    --get-urlmatch alone would hide all but the most specific helper.
    """
    repo, primary = info['path'], Path(info['common']) / 'config'
    if primary.is_symlink() or not primary.is_file() or primary.stat().st_nlink != 1:
        raise _conflict('共享 Git 配置不是独立的普通文件，无法保证只修改此仓库。')
    r = git(repo, 'config', '--includes', '--show-origin', '--show-scope', '-z', '--name-only', '--get-regexp',
            r'^(credential\.|core\.repositoryformatversion$)', check=False)
    if r.returncode not in (0, 1):
        raise _conflict('无法识别 Git 配置来源与顺序，请检查版本及 include 配置。')
    cells = r.stdout.split('\0')[:-1]
    if len(cells) % 3:
        raise _conflict('无法识别 Git 配置来源。')
    rows = []
    last = {}
    helper_positions = []
    for level, origin, name in zip(cells[::3], cells[1::3], cells[2::3]):
        direct = origin.startswith('file:') and (Path(repo) / origin[5:]).resolve() == primary
        if direct and level != 'local':
            raise _conflict('仓库配置也被其他配置来源引用，无法隔离 local 修改。')
        if not name.startswith('credential.'):
            continue
        scope, _, field = name[len('credential.'):].rpartition('.')
        owned_section = direct and scope == _context(url)
        if owned_section:
            last[field] = len(rows)
            if field == 'helper':
                helper_positions.append(len(rows))
        rows.append((level, scope, field, owned_section))
    for field in FIELDS:
        # A new subsection is appended to local config. If it exists already,
        # Git adds alongside existing values. Check what can follow each key.
        position = last.get(field, min(last.values()) if last else None)
        if field == 'helper' and len(helper_positions) >= 2:
            if _config_values(repo, url)['helper'][-2:] == ['', 'osxkeychain']:
                position = helper_positions[-2]  # the reset, before any possible intervening helper
        for n, (level, scope, other, own) in enumerate(rows):
            if other != field or own:
                continue
            if (level in ('worktree', 'command') or position is not None and n > position) and _applies(repo, scope, url, cache):
                raise _conflict('此 URL 的 %s 后面还有可能生效的配置（含 include 或 worktree），无法保证账号与助手链。' % field)


def _stamp(group, values):
    # Old values stay in the user's config. Keep only their count and order-sensitive digest.
    data = json.dumps([group, values], ensure_ascii=True).encode()
    return [len(values), hashlib.sha256(data).hexdigest()]


def _check_binding(repo, binding, installed=True):
    current = _config_values(repo, binding['url'])
    for field in FIELDS:
        count, digest = binding['prior'][field]
        prefix, tail = current[field][:count], current[field][count:]
        additions = binding['add'][field] if installed else []
        same = _stamp(binding['group'], prefix) == [count, digest]
        if not same or tail != additions:
            def display(values):
                return '[' + ', '.join(('空值' if not v else v) if v in additions else '已隐藏' for v in values) + ']'
            raise _conflict('%s 已被修改。预期原有 %d 项加 %s，当前共 %d 项，原有部分%s，后续 %s。已停止。' %
                            (field, count, display(additions), len(current[field]), '一致' if same else '已变化', display(tail)))
    return current


def _edit(repo, url, field, value, add):
    verb = ('--add',) if add else ('--fixed-value', '--unset-all')
    git(repo, 'config', '--local', *verb, 'credential.' + _context(url) + '.' + field, value)


def _change(repo, binding, adding, finish):
    """Compensate only successful edits, including a failed metadata save."""
    url = binding['url']
    expected = _check_binding(repo, binding, installed=not adding)
    edits = [(k, v) for k in FIELDS for v in binding['add'][k]]
    completed = []
    try:
        for field, value in (edits if adding else reversed(edits)):
            _expect(_config_values(repo, url), expected)
            after = list(expected[field])
            if adding:
                after.append(value)
            else:
                after.remove(value)
            try:
                _edit(repo, url, field, value, adding)
            except GitError:
                # A killed subprocess may already have completed its atomic key edit.
                if _config_values(repo, url)[field] == after:
                    expected[field] = after
                    completed.append((field, value))
                raise
            expected[field] = after
            completed.append((field, value))
        _expect(_config_values(repo, url), expected)
        finish()
    except (GitError, OSError) as error:
        for field, value in reversed(completed):
            _expect(_config_values(repo, url), expected)
            try:
                _edit(repo, url, field, value, not adding)
            except GitError:
                raise _conflict('无法撤销已完成的 Git 配置修改，请在本机检查当前目标的规则。') from None
            if adding:
                expected[field].remove(value)
            else:
                expected[field].append(value)
        if isinstance(error, GitError):
            raise
        raise GitError('GIT_STATE_WRITE', '无法保存绑定信息，本次配置修改已撤销。', 500) from None


def _group(info, bindings=()):
    common = Path(info['common'])
    stat = common.stat()
    prefix = os.fsencode(common) + b'\0'
    # v1.5.0 included the transient device number in rollback stamps. Keep
    # those stamps intact, but let new rules survive remounting the same path.
    legacy = hashlib.sha256(prefix + ('%s:%s' % (stat.st_dev, stat.st_ino)).encode()).hexdigest()
    if any(b['group'] == legacy for b in bindings):
        return legacy
    return hashlib.sha256(prefix + str(stat.st_ino).encode()).hexdigest()


def _commands(repo, url):
    # Always name the selected destination, including a pushurl that differs from fetch.
    cmd = shlex.join(['git', '-C', repo, '-c', 'core.askPass='])
    read = shlex.join(['ls-remote', '--', url])
    env = 'env -u GIT_CURL_VERBOSE -u SSLKEYLOGFILE '
    quiet = ('GIT_TRACE=0 GIT_TRACE_CURL=0 GIT_TRACE_PACKET=0 GIT_TRACE_REDACT=1 '
             'GIT_TRACE2=0 GIT_TRACE2_EVENT=0 GIT_TRACE2_PERF=0 ')
    return {'login_command': env + '-u GIT_ASKPASS -u SSH_ASKPASS ' + quiet +
                             'GIT_TERMINAL_PROMPT=1 ' + cmd + ' -c credential.interactive=true ' + read,
            'verify_command': env + quiet + 'GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/usr/bin/false SSH_ASKPASS=/usr/bin/false ' +
                              cmd + ' -c credential.interactive=false ' + read}


def _selection(info, selection, url, cache):
    affected = []
    found = False
    for remote in info['remotes']:
        for target in remote['targets']:
            selected = remote['name'] == selection['remote'] and target['direction'] == selection['direction'] and target['index'] == selection['index']
            if selected:
                if not target['supported'] or target['url'] != url:
                    raise _conflict('所选目标不可绑定或已变化，请刷新远端列表。')
                found = True
            if target.get('opaque'):
                raise _conflict('仓库内有无法安全识别的目标，不能排除凭据作用域重叠。')
            if target['protocol'] != urlsplit(url).scheme:
                continue
            if _applies(info['path'], _context(url), target['url'], cache):
                if not target['supported'] or remote['name'] != selection['remote'] or url != target['url']:
                    raise _conflict('该凭据规则也会匹配未选目标（%s · %s），不能按 remote 名隔离。' %
                                    (remote['name'], target['direction']))
                affected.append(remote['name'] + ' · ' + target['direction'])
    if not found or not affected:
        raise _conflict('所选远端已变化，或 Git 未匹配到所选 URL，请刷新仓库。')
    return affected


def _transport_config(repo, url, cache):
    # Repository discovery ignores process-injected config. Refuse a binding if native Git
    # could see a different repository, helper chain, HTTP identity or rewrite at runtime.
    if os.environ.get('NETRC') or any(p.is_file() and p.stat().st_size for p in
                                      (Path.home() / '.netrc', Path.home() / '_netrc')):
        raise _conflict('检测到 curl 的 netrc 账号来源，原生 Git 可能跳过所选助手。未读取其中内容，也未修改配置。')
    if any(os.environ.get(k) for k in ('GIT_CONFIG', 'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG_GLOBAL',
                                        'GIT_CONFIG_SYSTEM', 'GIT_DIR', 'GIT_COMMON_DIR', 'GIT_WORK_TREE',
                                        'GIT_EXEC_PATH', 'GIT_SSL_NO_VERIFY')):
        raise _conflict('后台环境覆盖了 Git 仓库、配置、助手路径或 TLS。请用日常的标准 Git 环境启动后台。')
    try:
        count = int(os.environ.get('GIT_CONFIG_COUNT', 0))
        if not 0 <= count <= len(os.environ):
            raise ValueError()
        for i in range(count):
            key = os.environ['GIT_CONFIG_KEY_' + str(i)]
            section, _, part = key.partition('.')
            scope, _, _ = part.rpartition('.')
            if (section.lower() in ('include', 'includeif', 'url', 'remote') or
                    section.lower() in ('credential', 'http') and _applies(repo, scope, url, cache, http=section.lower() == 'http')):
                raise _conflict('进程临时注入的 Git 配置可能覆盖目标地址或认证，请用相同的标准 Git 环境重新启动。')
    except (KeyError, ValueError):
        raise _conflict('临时 Git 配置无法验证。') from None
    r = git(repo, 'config', '--includes', '-z', '--get-regexp',
            r'^http\.(.*\.)?(extraheader|cookiefile|sslverify|sslcert|sslkey)$', check=False)
    if r.returncode not in (0, 1):
        raise _conflict('无法检查此地址的 HTTP 配置。')
    for entry in r.stdout.split('\0')[:-1]:
        key, _, value = entry.partition('\n')
        scope, _, name = key[5:].rpartition('.')
        if (value and name != 'sslverify' or name == 'sslverify' and value.lower() not in ('true', 'on', '1', 'yes')) and _applies(repo, scope, url, cache, http=True):
            raise _conflict('此地址另有 HTTP 请求头、Cookie、客户端证书或 TLS 验证设置，无法保证钥匙串绑定安全生效。')


def _keychain_neighbors(info, sel, url, cache):
    # An unset account, path or port is not a private namespace in osxkeychain.
    # Check unselected targets on this host before the human's first keychain store.
    addr = urlsplit(url)
    records = None
    checked = set()
    for remote in info['remotes']:
        for target in remote['targets']:
            other = target['url']
            if target['protocol'] != addr.scheme or other == url or other in checked:
                continue
            checked.add(other)
            alt = urlsplit(other)
            if alt.hostname != addr.hostname or (alt.port and addr.port and alt.port != addr.port):
                continue
            if alt.username and alt.username != sel['username']:
                continue
            if records is None:
                r = git(info['path'], 'config', '--includes', '-z', '--get-regexp',
                        r'^credential\.(.*\.)?(helper|username|usehttppath)$', check=False)
                if r.returncode not in (0, 1):
                    raise _conflict('无法核对同主机其他目标当前的账号选择。')
                records = [entry.partition('\n') for entry in r.stdout.split('\0')[:-1]]
            osx, account, by_path = False, None, False
            for key, sep, value in records:
                scope, _, field = key[len('credential.'):].rpartition('.')
                if not _applies(info['path'], scope, other, cache, strict=True):
                    continue
                if field == 'helper':
                    if not value:
                        osx = False
                    elif value == 'osxkeychain' or value not in KNOWN_HELPERS:
                        osx = True
                elif field == 'username':
                    account = value
                elif field == 'usehttppath':
                    by_path = not sep or value.lower() in ('true', 'on', 'yes', '1')
            if (osx and (alt.username or account) in (None, '', sel['username']) and
                    not (by_path and sel['use_http_path'] and alt.path.strip('/') != addr.path.strip('/'))):
                raise _conflict('同主机未选目标 %s 的助手可能共用该钥匙串条目。请先明确区分两个账号，或为两个目标都使用路径级凭据。' % remote['name'])


def _coverage(info, selection, url):
    cache = {}
    affected = _selection(info, selection, url, cache)
    _config_order(info, url, cache)
    _transport_config(info['path'], url, cache)
    _keychain_neighbors(info, selection, url, cache)
    for path in info['worktrees']:
        if path != info['path']:
            other = inspect_repo(path)
            if other['common'] != info['common'] or _selection(other, selection, url, cache) != affected:
                raise _conflict('其他 worktree 对这些目标的解析不同，无法隔离共享配置。')
            _config_order(other, url, cache)
            _transport_config(path, url, cache)
            _keychain_neighbors(other, selection, url, cache)
    return affected


def _ssh_config(info, command, installed):
    expected = [command] if installed else []
    primary = Path(info['common']) / 'config'
    if primary.is_symlink() or not primary.is_file() or primary.stat().st_nlink != 1:
        raise _conflict('请先核对仓库配置文件的链接和权限。')
    for scope in (('--local', '--no-includes'), ('--includes',)):
        result = git(info['path'], 'config', *scope, '-z', '--get-all', 'core.sshCommand', check=False)
        if result.returncode not in (0, 1) or result.stdout.split('\0')[:-1] != expected:
            raise _conflict('仓库已有 SSH 命令或绑定被改动，已保留原配置。请核对 core.sshCommand。')


def _ssh_coverage(info, entry, command, installed):
    if os.environ.get('GIT_SSH_COMMAND') or os.environ.get('GIT_SSH_VARIANT', 'ssh') != 'ssh':
        raise _conflict('环境变量覆盖了 Git 的 SSH 命令或类型，请先核对本机环境。')
    affected = None
    for path in info['worktrees']:
        current = info if path == info['path'] else inspect_repo(path)
        _ssh_config(current, command, installed)
        variant = git(path, 'config', '--get', 'ssh.variant', check=False)
        if variant.returncode != 1 and variant.stdout.strip() not in ('auto', 'ssh'):
            raise _conflict('当前 SSH 类型不兼容 OpenSSH，请核对 ssh.variant。')
        found = []
        for remote in current['remotes']:
            for t in remote['targets']:
                if t['protocol'] != 'ssh' or t['opaque'] or ssh_destination(t['url']) != ssh_destination(entry['url']):
                    continue
                if not t['supported'] or remote['name'] != entry['remote'] or t['url'] != entry['url']:
                    raise _conflict('其他 SSH 目标与所选地址重叠，不能分别指定账号。')
                found.append(remote['name'] + ' · ' + t['direction'])
        if (entry['remote'] + ' · ' + entry['direction'] not in found or
                current['common'] != info['common'] or affected is not None and affected != found):
            raise _conflict('所选 SSH 远端已变化，或共享工作树中的地址不同。')
        affected = found
    return affected


def _change_ssh(info, command, adding, shared, finish):
    # One adapter per repository. All unbound SSH targets retain the default transport.
    _ssh_config(info, command, shared or not adding)
    def edit(add):
        verb = ('--add',) if add else ('--fixed-value', '--unset-all')
        git(info['path'], 'config', '--local', *verb, 'core.sshCommand', command)
    if not shared:
        edit(adding)
    try:
        finish()
    except (GitError, OSError):
        if not shared:
            _ssh_config(info, command, adding)
            edit(not adding)
        raise


def _save_account(state, body, site, username, repo=None, path=''):
    password = body['password']
    if any(c in password for c in '\r\n\0') or len(password.encode()) > 65536:
        raise GitError('GIT_SECRET_INVALID', '密码或令牌包含无效字符或长度超限。')
    if site.startswith('http://') and body.get('confirm_http') is not True:
        raise GitError('GIT_INSECURE', 'HTTP 明文传输账号和凭据，请优先使用 HTTPS，或明确确认风险。')
    if site.startswith('ssh://'):
        if '@' in username:
            raise GitError('GIT_SSH_USER', '请填写 SSH 登录用户名。')
        store_password(site, username, password)
    else:
        store_web(repo, site, username, password, path)
    account = dict(site=site, username=username)
    if not path and account not in state['accounts']:
        state['accounts'].append(account)


class GitRemotes:
    def __init__(self, runtime_dir):
        self.file = Path(runtime_dir) / 'git-remotes.json'
        self.previews = {}

    @contextmanager
    def _state(self):
        self.file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock = os.open(self.file.with_suffix('.lock'), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                state = json.loads(self.file.read_text(encoding='utf-8'))
                state.setdefault('accounts', [])
                if set(state) != {'repos', 'bindings', 'accounts'} or not isinstance(state['accounts'], list):
                    raise ValueError()
                for account in state['accounts']:
                    if (set(account) != {'site', 'username'} or site_address(account['site']) != account['site']
                            or not safe_username(account['username'])):
                        raise ValueError()
                groups = set()
                for rid, row in state['repos'].items():
                    if (set(row) != {'path', 'group'} or not re.fullmatch('[0-9a-f]{24}', rid)
                            or not re.fullmatch('[0-9a-f]{64}', row['group'])):
                        raise ValueError()
                    safe_repo_path(row['path'])
                    groups.add(row['group'])
                for bid, b in state['bindings'].items():
                    extra = {'auth', 'identity'} if 'auth' in b else {'prior', 'add'}
                    if (set(b) != {'group', 'remote', 'direction', 'index', 'url', 'username', 'use_http_path'} | extra or
                            not re.fullmatch('[0-9a-f]{24}', bid) or b['group'] not in groups or
                            b['direction'] not in ('fetch', 'push') or type(b['index']) is not int or b['index'] != 0 or
                            type(b['use_http_path']) is not bool):
                        raise ValueError()
                    safe_remote_name(b['remote'])
                    safe_username(b['username'])
                    if 'auth' in b:
                        if (b['auth'] not in ('ssh_key', 'ssh_password') or b['use_http_path'] or
                                ssh_destination(b['url'])[0] not in (None, b['username'])):
                            raise ValueError()
                        if b['identity'] != '':
                            safe_repo_path(b['identity'])
                        continue
                    safe_web(b['url'])
                    prior, add = b['prior'], b['add']
                    if (set(prior) != set(FIELDS) or set(add) != set(FIELDS) or
                            any(len(stamp) != 2 or type(stamp[0]) is not int or stamp[0] < 0
                                or not re.fullmatch('[0-9a-f]{64}', stamp[1]) for stamp in prior.values()) or
                            add['helper'] not in ([], ['osxkeychain'], ['', 'osxkeychain']) or
                            add['username'] not in ([], [b['username']]) or
                            add['usehttppath'] not in ([], ['true' if b['use_http_path'] else 'false'])):
                        raise ValueError()
            except FileNotFoundError:
                state = {'repos': {}, 'bindings': {}, 'accounts': []}
            except (ValueError, KeyError, AttributeError, TypeError, GitError):
                raise _conflict('Git 登记文件无法识别，已保留原文件。') from None
            yield state
        finally:
            os.close(lock)

    @staticmethod
    def _info(state, rid):
        row = state['repos'].get(rid)
        if not row:
            raise GitError('GIT_REPO_UNKNOWN', '未登记此仓库。', 404)
        info = inspect_repo(row['path'])
        group = _group(info, state['bindings'].values())
        if group != row['group']:
            # A volume remount can change st_dev. For an inventory-only entry
            # refresh in memory. A confirmed binding persists the new identity.
            if info['path'] != row['path'] or any(b['group'] == row['group'] for b in state['bindings'].values()):
                raise _conflict('该目录的 Git 仓库标识已变化，请核对原仓库和绑定。')
            row['group'] = group
        return info

    def _detail(self, state, rid, info):
        group = state['repos'][rid]['group']
        bindings = []
        for bid, b in state['bindings'].items():
            if b['group'] != group:
                continue
            row = {k: b[k] for k in ('remote', 'direction', 'index', 'url', 'username', 'use_http_path')}
            row.update(id=bid, status='configured', login_command='', verify_command='',
                       site=account_target(b['url'])[0], auth=b.get('auth', 'web'), identity=b.get('identity', ''))
            try:
                if 'auth' in b:
                    _ssh_coverage(info, b, ssh_command(self.file, group), True)
                else:
                    _check_binding(info['path'], b)
                    _coverage(info, b, b['url'])
                    row.update(_commands(info['path'], b['url']))
            except GitError as e:
                row.update(status='conflict', reason=e.message)
            bindings.append(row)
            for remote in info['remotes']:
                for target in remote['targets']:
                    if remote['name'] == b['remote'] and target['url'] == b['url']:
                        target['binding_id'] = bid
        return dict(id=rid, path=info['path'], worktrees=info['worktrees'], remotes=info['remotes'],
                    bindings=bindings, accounts=state['accounts'], supported=is_macos(), message=PLATFORM_MESSAGE)

    def _plan(self, state, rid, sel):
        info = self._info(state, rid)
        username = safe_username(sel['username'])
        targets = [t for r in info['remotes'] if r['name'] == sel['remote'] for t in r['targets']
                   if t['direction'] == sel['direction'] and t['index'] == sel['index']]
        if not targets or not targets[0]['supported']:
            raise GitError('GIT_TARGET_UNSUPPORTED', targets[0]['reason'] if targets else '请选择列表中的远端目标。')
        target = targets[0]
        url, site = target['url'], target['site']
        group = state['repos'][rid]['group']
        if target['username'] is not None and target['username'] != username:
            raise _conflict('URL 已指定其他用户名，请核对远端地址。')
        if target['protocol'] == 'ssh':
            auth, identity = sel.get('auth', 'ssh_key'), sel.get('identity', '')
            if (auth not in ('ssh_key', 'ssh_password') or sel['use_http_path'] or '@' in username
                    or auth == 'ssh_password' and identity):
                raise GitError('GIT_SSH_SETTINGS', '请选择 SSH 密钥或 SSH 密码并核对登录名。')
            if identity:
                identity = safe_repo_path(os.path.expanduser(identity))
                if not Path(identity).is_file() or identity.endswith('.pub'):
                    raise GitError('GIT_IDENTITY', '请指定本机已有的 SSH 私钥文件路径，无需填写私钥内容。')
            entry = dict(sel, group=group, url=url, auth=auth, identity=identity)
            existing = None
            managed = {i: b for i, b in state['bindings'].items() if 'auth' in b and b['group'] == group}
            for bid, b in managed.items():
                if ssh_destination(b['url']) == ssh_destination(url):
                    if b != entry:
                        raise _conflict('此 SSH 目标已有其他绑定，请先核对并解绑。')
                    existing = bid
            affected = _ssh_coverage(info, entry, ssh_command(self.file, group), bool(managed))
            preview = dict(scope='local · ' + str(Path(info['common']) / 'config') + ' · ' + url,
                           affected=affected, worktrees=info['worktrees'], site=site, auth=auth,
                           username=username, identity=identity, use_http_path=False,
                           changes=['仅在此仓库配置 core.sshCommand，按 SSH 登录名、主机、端口和路径匹配。',
                                    'SSH 密钥 · ' + (identity or '系统默认密钥或 ssh-agent') if auth == 'ssh_key'
                                    else '直连服务器，自动使用此站点的 SSH 登录密码。'])
            return info, entry, preview, existing
        if 'auth' in sel or 'identity' in sel:
            raise GitError('GIT_FIELDS', '网站账号不支持 SSH 选项。')
        addr = urlsplit(url)
        affected = _coverage(info, sel, url)
        existing = None
        for bid, b in state['bindings'].items():
            if 'auth' in b:
                continue
            a = urlsplit(b['url'])
            if (a.scheme == addr.scheme and a.hostname == addr.hostname and (a.port == addr.port or not a.port or not addr.port)
                    and b['username'] == username and (a.path.strip('/') != addr.path.strip('/') or a.port != addr.port)
                    and (b['use_http_path'] or sel['use_http_path'] or a.port != addr.port)
                    and not (b['use_http_path'] and sel['use_http_path'] and a.path.strip('/') != addr.path.strip('/'))):
                raise _conflict('同主机和账号已有另一条绑定。需要区分 Token 时，请为不同仓库路径都开启按路径区分，并核对端口。')
            if b['group'] != group:
                continue
            if b['url'] == url:
                if b['remote'] != sel['remote'] or b['username'] != username or b['use_http_path'] != sel['use_http_path']:
                    raise _conflict('此 URL 已有不同绑定，请先核对并显式解绑。')
                _check_binding(info['path'], b)
                existing = bid
            else:
                if _applies(info['path'], _context(b['url']), url, {}) or _applies(info['path'], _context(url), b['url'], {}):
                    raise _conflict('URL 与已有绑定的规则范围重叠，请先核对此仓库的绑定。')
        if existing:
            entry = state['bindings'][existing]
        else:
            before = _config_values(info['path'], url)
            entry = dict(sel, group=group, url=url, add=_additions(before, username, sel['use_http_path']),
                         prior={k: _stamp(group, v) for k, v in before.items()})
        require_keychain(info['path'])
        preview = dict(scope='local · ' + str(Path(info['common']) / 'config') + ' · credential.' + _context(url),
                       affected=affected, worktrees=info['worktrees'], username=username, site=site, auth='web',
                       use_http_path=sel['use_http_path'], **_commands(info['path'], url))
        changes = ['%s 新增 %s' % (k, '、'.join(v if v else '空值（重置继承的助手）' for v in entry['add'][k]))
                   for k in FIELDS if entry['add'][k] and not existing]
        preview['changes'] = changes or ['当前配置已符合选择，无需新增规则。']
        return info, entry, preview, existing

    def request(self, method, parts, body, session, audit=None):
        routes = {('GET', 'repos'): set(), ('POST', 'repos'): {'path'},
                  ('POST', 'accounts'): {'site', 'username', 'password', 'confirm_http'},
                  ('POST', 'preview'): {'repo_id', 'remote', 'direction', 'index', 'username', 'use_http_path'},
                  ('POST', 'bind'): {'preview_id'}, ('POST', 'test'): {'repo_id', 'binding_id'},
                  ('POST', 'unbind'): {'repo_id', 'binding_id'}}
        detail = len(parts) == 2 and parts[0] == 'repos' and method == 'GET'
        fields = set() if detail else routes.get((method, parts[0])) if len(parts) == 1 else None
        if fields is None:
            raise GitError('GIT_ROUTE_UNKNOWN', 'Git 接口或请求方法不受支持。', 404)
        action = parts[0]
        optional = {'preview': {'auth', 'identity'}, 'bind': {'password', 'confirm_http'}}.get(action, set())
        if not isinstance(body, dict) or not fields <= set(body) <= fields | optional:
            raise GitError('GIT_FIELDS', 'Git 请求字段不正确。凭据只能在确认保存时提交。')
        for k in set(body) - {'index', 'use_http_path', 'confirm_http'}:
            if not isinstance(body[k], str) or not body[k]:
                raise GitError('GIT_FIELDS', 'Git 请求参数无效。')
        if 'confirm_http' in body and type(body['confirm_http']) is not bool:
            raise GitError('GIT_FIELDS', '请核对 HTTP 确认选项。')
        if action != 'repos' and not is_macos():
            raise GitError('GIT_PLATFORM', PLATFORM_MESSAGE)
        if action == 'preview' and (body['direction'] not in ('fetch', 'push') or type(body['index']) is not int
                                    or body['index'] < 0 or type(body['use_http_path']) is not bool):
            raise GitError('GIT_FIELDS', '请选择一个远端目标与有效的路径设置。')
        with self._state() as state:
            if action == 'accounts':
                site, username = site_address(body['site']), safe_username(body['username'])
                _save_account(state, body, site, username)
                _atomic_write_json(self.file, state)
                return dict(accounts=state['accounts'])
            if action == 'repos':
                if detail:
                    return self._detail(state, parts[1], self._info(state, parts[1]))
                if method == 'GET':
                    return dict(supported=is_macos(), message=PLATFORM_MESSAGE, accounts=state['accounts'],
                                repos=[{'id': i, 'path': r['path']} for i, r in state['repos'].items()])
                if not is_macos():
                    raise GitError('GIT_PLATFORM', PLATFORM_MESSAGE)
                info = inspect_repo(body['path'])
                group = _group(info, state['bindings'].values())
                for rid, r in state['repos'].items():
                    if r['path'] == info['path']:
                        return self._detail(state, rid, self._info(state, rid))
                rid = secrets.token_hex(12)
                state['repos'][rid] = dict(path=info['path'], group=group)
                _atomic_write_json(self.file, state)
                return self._detail(state, rid, info)
            if action in ('preview', 'bind'):
                now = time.monotonic()
                self.previews = {s: p for s, p in self.previews.items() if p['until'] > now}
                if action == 'preview':
                    rid = body['repo_id']
                    sel = {k: v for k, v in body.items() if k != 'repo_id'}
                    _, entry, preview, _ = self._plan(state, rid, sel)
                    pid = secrets.token_hex(16)
                    self.previews[session] = dict(id=pid, until=now + 600, rid=rid, sel=sel,
                                                  entry=entry, preview=preview)
                    return dict(preview, preview_id=pid)
                saved = self.previews.get(session)
                if not saved or saved['id'] != body['preview_id']:
                    raise _conflict('预览已失效，请重新预览后确认。')
                rid = saved['rid']
                if audit is not None:
                    audit['target'] = rid + '/' + saved['sel']['remote'] + ' · ' + saved['sel']['direction']
                info, entry, preview, bid = self._plan(state, rid, saved['sel'])
                if saved.get('bound') and saved['bound'] != bid:
                    raise _conflict('该确认对应的绑定已撤销，请重新预览。')
                if saved['entry'] != entry or any(saved['preview'][k] != v for k, v in preview.items() if k != 'changes'):
                    raise _conflict('预览后目标或配置已变化，请重新预览。')
                site = preview['site']
                if site.startswith('http://') and body.get('confirm_http') is not True:
                    raise GitError('GIT_INSECURE', 'HTTP 会明文传输凭据，需明确确认风险后再绑定。')
                if 'password' in body and entry.get('auth') == 'ssh_key':
                    raise GitError('GIT_FIELDS', 'SSH 密钥模式不接收密码。')
                if (entry.get('auth') == 'ssh_password' and 'password' not in body
                        and dict(site=site, username=entry['username']) not in state['accounts']):
                    raise GitError('GIT_PASSWORD_REQUIRED', '首次使用此账号需要填写 SSH 登录密码。')
                if saved.get('bound') and 'password' in body:
                    raise _conflict('本次确认已完成，更新凭据请重新预览。')
                def finish():
                    if 'auth' in entry:
                        _ssh_coverage(self._info(state, rid), entry, ssh_command(self.file, entry['group']), True)
                    else:
                        _coverage(self._info(state, rid), entry, entry['url'])
                    if 'password' in body:
                        path = urlsplit(entry['url']).path.strip('/') if entry['use_http_path'] else ''
                        _save_account(state, body, site, entry['username'], info['path'], path)
                    _atomic_write_json(self.file, state)
                if not bid:
                    bid = secrets.token_hex(12)
                    shared = any('auth' in b and b['group'] == entry['group'] for b in state['bindings'].values())
                    state['bindings'][bid] = entry
                    if 'auth' in entry:
                        _change_ssh(info, ssh_command(self.file, entry['group']), True, shared, finish)
                    else:
                        _change(info['path'], entry, True, finish)
                elif 'password' in body:
                    finish()
                saved['bound'] = bid
                return self._detail(state, rid, info)
            rid, bid = body['repo_id'], body['binding_id']
            info = self._info(state, rid)
            b = state['bindings'].get(bid)
            if not b and action == 'unbind':
                return self._detail(state, rid, info)
            if not b or b['group'] != state['repos'][rid]['group']:
                raise GitError('GIT_BINDING_UNKNOWN', '此仓库没有该绑定。', 404)
            if audit is not None:
                audit['target'] = rid + '/' + b['remote'] + ' · ' + b['direction']
            if 'auth' in b:
                command = ssh_command(self.file, b['group'])
                if action == 'unbind':
                    del state['bindings'][bid]
                    shared = any('auth' in other and other['group'] == b['group'] for other in state['bindings'].values())
                    _change_ssh(info, command, False, shared, lambda: _atomic_write_json(self.file, state))
                    return self._detail(state, rid, info)
                _ssh_coverage(info, b, command, True)
            elif action == 'unbind':
                # Removing owned keys is still safe after a remote rename or a URL change.
                _check_binding(info['path'], b)
                _config_order(info, b['url'], {})
                del state['bindings'][bid]
                _change(info['path'], b, False, lambda: _atomic_write_json(self.file, state))
                return self._detail(state, rid, info)
            else:
                _check_binding(info['path'], b)
                _coverage(info, b, b['url'])
        if 'auth' in b:
            return test_ssh(info['path'], b['url'], command)
        return test_read(info['path'], b['url'], b['username'], b['use_http_path'])


def web_dispatch(app, session, method, parts, body, source):
    admin = app._admin_api
    with admin.lock:
        if not hasattr(admin, 'git_remotes'):
            admin.git_remotes = GitRemotes(app.runtime_dir)
    action = parts[0] if len(parts) == 1 and parts[0] in ('test', 'bind', 'unbind', 'accounts') else None
    audit = {}
    try:
        if isinstance(body, dict) and 'password' in body and source not in ('127.0.0.1', '::1'):
            raise GitError('GIT_LOCAL_ONLY', '仅可在本机 127.0.0.1 控制台保存凭据。', 403)
        data = admin.git_remotes.request(method, parts, body, session.nonce, audit)
    except Exception as exc:
        # Git/config/OS diagnostics and malformed state can contain credentials.
        if action:
            app.audit('git.' + action, 'deny', source=source, **audit)
        if isinstance(exc, GitError):
            raise
        raise GitError('GIT_UNAVAILABLE', '无法访问本机 Git 配置或绑定记录，请检查仓库路径和文件权限。', 503) from None
    if action:
        app.audit('git.' + action, 'allow' if data.get('readable', True) else 'error',
                  source=source, note=data.get('status') if action == 'test' else None, **audit)
    return data
