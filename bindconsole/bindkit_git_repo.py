"""Local Git inventory. Only validated addresses may leave this module."""
import ipaddress
import os
import re
import subprocess
from urllib.parse import urlsplit


class GitError(Exception):
    def __init__(self, code, message, status=400):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def resolve_git(repo=None):
    root = _canonical_path(repo) if repo is not None else None
    for folder in os.get_exec_path():
        if not os.path.isabs(folder):
            continue
        entry = os.path.abspath(os.path.join(folder, 'git'))
        if os.path.isfile(entry) and os.access(entry, os.X_OK):
            resolved = os.path.realpath(entry)
            if root and any(os.path.commonpath((root, p)) == root
                            for p in (entry, resolved, os.path.realpath(folder))):
                raise GitError('GIT_EXECUTABLE_UNSAFE', 'Git 可执行文件位于选定仓库中，已停止操作')
            return resolved
    raise GitError('GIT_UNAVAILABLE', '无法在本机 PATH 的绝对目录中找到 Git')


def git(repo, *args, check=True):
    """Run local Git builtins with the checkout's normal on-disk configuration."""
    env = {key: os.environ[key] for key in ('HOME', 'XDG_CONFIG_HOME') if key in os.environ}
    env.update(PATH=os.pathsep.join(p for p in os.get_exec_path() if os.path.isabs(p)),
               LC_ALL='C', GIT_TERMINAL_PROMPT='0', GIT_ASKPASS='/usr/bin/false',
               GIT_OPTIONAL_LOCKS='0', GIT_ALLOW_PROTOCOL='', GIT_NO_LAZY_FETCH='1',
               GIT_TRACE2='0', GIT_TRACE2_EVENT='0', GIT_TRACE2_PERF='0',
               GIT_CEILING_DIRECTORIES=os.path.dirname(os.path.realpath(repo)))
    if os.environ.get('GIT_CONFIG_NOSYSTEM') == '1':
        env['GIT_CONFIG_NOSYSTEM'] = '1'
    try:
        proc = subprocess.run([resolve_git(repo), '--no-pager', *args], cwd=repo, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise GitError('GIT_UNAVAILABLE', '无法在指定目录运行 Git，请检查 Git 安装和目录权限') from None
    if proc.returncode:
        if check:
            raise GitError('GIT_COMMAND_FAILED', 'Git 操作失败，请检查仓库和配置文件')
        return subprocess.CompletedProcess([], proc.returncode, '', '')
    # NUL-delimited config may contain CRLF or non-UTF-8 bytes. Do not normalize either.
    return subprocess.CompletedProcess(proc.args, 0, proc.stdout.decode('utf-8', 'surrogateescape'), '')


_TOKEN_PREFIX = (r'gh[pousr]_|github_pat_|gl(?:pat|rt|dt|cbt|oas|soat|agent)-|bitbucket_token_|'
                 r'atatt3|atctt3|(?:AKIA|ASIA)[0-9A-Z]{12}|eyJ[A-Za-z0-9_-]{6}')
_SECRET = re.compile(_TOKEN_PREFIX + r'|(?:password|passwd|secret|token|api[-_]?key|bearer)|'
                     r'[a-f0-9]{24}|[a-z0-9]{32}', re.IGNORECASE | re.ASCII)
_PRIVATE_PATH = re.compile(_TOKEN_PREFIX + r'|://|(?:^|/)(?:https?|ssh|git|file|ftp):/+|'
                           r'(?:password|passwd|secret|token|api[-_]?key|bearer)\s*[:=]|'
                           r'(?:^|/)[^/:@\s]+:[^/@\s]+@', re.IGNORECASE | re.ASCII)
_USER = r'[A-Za-z0-9][A-Za-z0-9_.+\-]{0,127}'
_HOST = r'\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.\-]+'
_PATH = r'[A-Za-z0-9._~+\-]+(?:/[A-Za-z0-9._~+\-]+)*/?'
_HTTPS = re.compile(r'https://(?:(?P<user>' + _USER + r')@)?(?P<host>' + _HOST + r')'
                    r'(?::(?P<port>[0-9]{1,5}))?/(?P<path>' + _PATH + r')')
_SCP = re.compile(r'(?:(?P<user>' + _USER + r')@)?(?P<host>' + _HOST + r'):(?!:)/?(?P<path>.+)', re.DOTALL)
_IPV6_REASON = 'osxkeychain 无法可靠区分 IPv6 字面量，请使用 DNS 主机名'
_HIDDEN = '（地址已隐藏）'


def _suspicious(value):
    return _SECRET.search(value) or any(re.search('[a-z]', word) and re.search('[A-Z]', word) and re.search('[0-9]', word)
                                        for word in re.findall(r'[A-Za-z0-9_-]{24,}', value))


def safe_repo_path(path):
    if isinstance(path, os.PathLike):
        path = os.fspath(path)
    # Git's discovery ceiling uses a path list and cannot escape its separator.
    if (isinstance(path, str) and os.path.isabs(path) and path.isprintable()
            and os.pathsep not in path and not _PRIVATE_PATH.search(path)):
        return path
    raise GitError('GIT_PATH_INVALID', '请选择不含敏感信息的本地 Git 工作树绝对路径')


def _canonical_path(path):
    return safe_repo_path(os.path.realpath(safe_repo_path(path)))


def safe_remote_name(value):
    if (isinstance(value, str) and len(value) <= 128 and not _suspicious(value) and '..' not in value
            and all(not part.endswith('.lock') and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*', part)
                    for part in value.split('/'))):
        return value
    raise GitError('GIT_REMOTE_INVALID', '远程名称含敏感信息或不受支持的字符')


def _host_ok(host):
    if host.startswith('['):
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            return False
        return True
    if all(re.fullmatch(r'(?:0[xX][0-9a-fA-F]+|[0-9]+)', label) for label in host.split('.')):
        try:
            return str(ipaddress.IPv4Address(host)) == host
        except ValueError:
            return False
    return len(host) <= 253 and all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
                                    for label in host.split('.'))


def safe_username(value):
    if isinstance(value, str) and len(value) <= 254 and not _suspicious(value):
        user, sep, domain = value.partition('@')
        if re.fullmatch(_USER, user) and (not sep or (domain and not domain.startswith('[') and _host_ok(domain))):
            return value
    raise GitError('GIT_USERNAME_INVALID', '请输入常规账号用户名或邮箱，请勿填写密码或 token')


def _https_parts(value):
    match = _HTTPS.fullmatch(value) if isinstance(value, str) and len(value) <= 2048 else None
    if match and not _suspicious(value) and _host_ok(match['host']):
        port = match['port']
        if (port is None or (not port.startswith('0') and int(port) <= 65535)) and not any(
                part in ('.', '..') for part in match['path'].split('/')):
            return match
    return None


def safe_https(value):
    parts = _https_parts(value)
    if parts:
        if parts['host'].startswith('['):
            raise GitError('GIT_IPV6_UNSUPPORTED', _IPV6_REASON)
        return value
    raise GitError('GIT_URL_UNSAFE', '该地址无法安全用于 HTTPS 凭据，请检查仓库地址并移除其中的敏感信息')


def safe_web(value):
    if isinstance(value, str) and value.startswith('http://'):
        safe_https('https://' + value[7:])
        return value
    return safe_https(value)


def site_address(value):
    """A site is an origin. Never silently widen a pasted repository path to a site."""
    if isinstance(value, str) and re.fullmatch(r'(https?|ssh)://[^/@]+/?', value):
        scheme, authority = value.rstrip('/').split('://', 1)
        safe_https('https://' + authority + '/probe.git')
        return scheme + '://' + authority.lower()
    raise GitError('GIT_SITE_INVALID', '请填写站点地址，例如 https://git.example.com，可带端口，请去掉账号和路径。')


def ssh_destination(url):
    """Return the user, host, explicit port and the path Git passes to OpenSSH."""
    if not isinstance(url, str) or _display(url) != ('ssh', url, False) or '[' in url:
        raise GitError('GIT_SSH_URL', '请选择有效的 SSH 远端地址。')
    if '://' in url:
        addr = urlsplit(url)
        path = addr.path[1:] if addr.path.startswith('/~') else addr.path
        return addr.username, addr.hostname, addr.port, path
    host, path = url.split(':', 1)
    user, _, name = host.rpartition('@')
    return user or None, name.lower(), None, path


def account_target(url):
    if url.startswith(('http://', 'https://')):
        addr = urlsplit(url)
        return addr.scheme + '://' + addr.netloc.rsplit('@', 1)[-1].lower(), addr.username
    user, host, port, _ = ssh_destination(url)
    return 'ssh://' + host + (':' + str(port) if port else ''), user


def _display(value):
    """Return protocol, safe display and whether this may hide an HTTPS credential context."""
    scheme, sep, rest = value.partition('://')
    protocol = scheme.lower() if sep else ''
    if protocol in ('https', 'http', 'ssh', 'git+ssh', 'ssh+git'):
        kind = 'ssh' if 'ssh' in protocol else protocol
        if scheme != protocol or not _https_parts('https://' + rest):
            return kind, _HIDDEN, True
        return kind, value, False
    # Git's scp-like syntax permits a relative or an absolute path after the colon.
    scp = _SCP.fullmatch(value) if not sep and len(value) <= 2048 else None
    if scp:
        if not _https_parts('https://' + ((scp['user'] + '@') if scp['user'] else '') + scp['host'] + '/' + scp['path']):
            return 'ssh', _HIDDEN, True
        return 'ssh', value, False
    # A local or native Git transport cannot use a credential.https:// rule.
    if protocol in ('file', 'git') or value.startswith(('/', './', '../')):
        return protocol if protocol in ('file', 'git') else 'local', _HIDDEN, False
    return 'other', _HIDDEN, True


def _config(repo, operation, key, *options):
    proc = git(repo, 'config', '--includes', '--null', *options, operation, key, check=False)
    if proc.returncode == 1:
        return []
    if proc.returncode or not proc.stdout.endswith('\0'):
        raise GitError('GIT_CONFIG_UNREADABLE', '无法读取 Git 的有效配置')
    return proc.stdout[:-1].split('\0')


def _unknown(direction, reason):
    return dict(direction=direction, index=0, url=_HIDDEN, protocol='other',
                supported=False, reason=reason, opaque=True)


def _targets(repo, name, keys, rewrites):
    if name is None:
        return [_unknown(d, '该远程配置无法安全识别') for d in ('fetch', 'push')]
    urls = _config(repo, '--get-all', 'remote.' + name + '.url') if 'url' in keys else []
    pushurls = _config(repo, '--get-all', 'remote.' + name + '.pushurl') if 'pushurl' in keys else []
    custom = bool(keys & {'vcs', 'proxy', 'proxyauthmethod', 'uploadpack', 'receivepack'})
    targets = []
    for direction, raw in (('fetch', urls), ('push', pushurls or urls)):
        flags = ('--push', '--all') if direction == 'push' else ('--all',)
        proc = git(repo, 'remote', 'get-url', *flags, '--', name, check=False)
        # get-url separates values with LF, unlike git config -z. A raw LF destroys that boundary.
        valid_output = not proc.returncode and proc.stdout.endswith('\n') and all('\n' not in url for url in raw)
        effective = proc.stdout[:-1].split('\n') if valid_output else []
        if not raw or len(raw) != len(effective):
            targets.append(_unknown(direction, '无法逐项核对远程地址和 Git 的有效配置'))
            continue
        for index, (original, actual) in enumerate(zip(raw, effective)):
            kind, display, opaque = _display(actual)
            if _display(original)[2]:
                display, opaque = _HIDDEN, True
            applicable = ('insteadof', 'pushinsteadof') if direction == 'push' and not pushurls else ('insteadof',)
            rewritten = actual != original or any(original.startswith(prefix)
                                                   for rule, prefix in rewrites if rule in applicable)
            if custom:
                reason, opaque = '该远程指定了自定义传输或代理，暂不支持绑定', True
            elif opaque:
                reason = '地址含敏感信息或结构不明，已隐藏'
            elif kind in ('http', 'https', 'ssh') and '[' in actual:
                reason = 'SSH 绑定暂不支持 IPv6 字面量，请使用 DNS 主机名' if kind == 'ssh' else _IPV6_REASON
            elif rewritten:
                reason = 'Git 的 URL 重写规则作用于此地址，暂不支持绑定'
            elif len(urls) > 1 or len(pushurls) > 1:
                reason = '此远程配置了多个 fetch 或 push URL，暂不支持绑定'
            elif kind not in ('https', 'http', 'ssh'):
                reason = '只支持 HTTPS、HTTP 和 SSH 远程地址'
            else:
                reason = ''
            if rewritten and '重写' not in reason:
                reason += '（Git URL 重写已生效）'
            targets.append(dict(direction=direction, index=index, url=display, protocol=kind,
                                supported=not reason, reason=reason, opaque=opaque))
            if not reason:
                targets[-1]['site'], targets[-1]['username'] = account_target(display)
    return targets


def _inventory_error(root, code, message):
    version = re.match(r'git version (\d+)\.(\d+)', git(root, '--version', check=False).stdout)
    if version and tuple(map(int, version.groups())) < (2, 36):
        return GitError('GIT_VERSION_UNSUPPORTED', '当前 Git 无法安全列出工作树，请升级到 Git 2.36 或更高版本')
    return GitError(code, message)


def inspect_repo(path):
    root = _canonical_path(path)
    if not os.path.exists(os.path.join(root, '.git')):
        raise GitError('GIT_NOT_WORKTREE', '请选择非裸 Git 仓库的工作树根目录')
    result = git(root, 'rev-parse', '--is-bare-repository', '--is-inside-work-tree', '--path-format=absolute',
                 '--show-toplevel', '--git-common-dir', '--absolute-git-dir', check=False)
    fields = result.stdout.split('\n')
    if result.returncode or len(fields) != 6 or fields[:2] != ['false', 'true'] or _canonical_path(fields[2]) != root:
        raise _inventory_error(root, 'GIT_NOT_WORKTREE', '请选择非裸 Git 仓库的工作树根目录')
    common, gitdir = _canonical_path(fields[3]), _canonical_path(fields[4])
    listed = git(root, 'worktree', 'list', '--porcelain', '-z', check=False)
    if listed.returncode or not listed.stdout.endswith('\0'):
        raise _inventory_error(root, 'GIT_WORKTREE_UNKNOWN', '无法读取 Git 登记的工作树')
    worktrees = [_canonical_path(f[len('worktree '):]) for f in listed.stdout.split('\0') if f.startswith('worktree ')]
    # With --separate-git-dir Git lists the main metadata directory as the main checkout.
    if worktrees and worktrees[0] == common and gitdir == common:
        worktrees[0] = root
    if root not in worktrees:
        raise GitError('GIT_WORKTREE_UNKNOWN', '选定路径与 Git 登记的工作树不一致')

    names = {}
    for key in _config(root, '--get-regexp', r'^remote\.', '--name-only'):
        name, dot, option = key[len('remote.'):].rpartition('.')
        if dot:
            names.setdefault(name, set()).add(option)
    rewrites = []
    for entry in _config(root, '--get-regexp', r'^url\..*\.(insteadof|pushinsteadof)$'):
        key, sep, prefix = entry.partition('\n')
        rule = key.rsplit('.', 1)[-1]
        if not sep or rule not in ('insteadof', 'pushinsteadof'):
            raise GitError('GIT_CONFIG_UNREADABLE', '无法安全核对 Git 的 URL 重写配置')
        rewrites.append((rule, prefix))
    remotes = []
    for n, (name, keys) in enumerate(sorted(names.items()), 1):
        try:
            name = safe_remote_name(name)
        except GitError:
            name = None
        remotes.append(dict(name=name or '（远程名称已隐藏 %d）' % n, targets=_targets(root, name, keys, rewrites)))
    # Legacy named remotes are still used by Git, but git remote/config do not enumerate them.
    for folder in ('remotes', 'branches'):
        legacy = os.path.join(common, folder)
        try:
            if not os.path.islink(legacy):
                with os.scandir(legacy) as entries:
                    if next(entries, None) is None:
                        continue
        except FileNotFoundError:
            continue
        except OSError:
            pass  # Cannot exclude an old remote with an overlapping URL.
        remotes.append(dict(name='（旧式远程配置）', targets=[
            _unknown(d, '旧式 Git 远程配置的凭据范围无法安全确认') for d in ('fetch', 'push')]))
        break
    return dict(path=root, common=common, worktrees=worktrees, remotes=remotes)
