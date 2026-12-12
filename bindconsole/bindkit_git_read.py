"""Native macOS Git credential storage and isolated, read-only Git checks."""
import ctypes
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from bindkit_git_repo import GitError, resolve_git, safe_web, safe_username


_SYSTEM_PATH = '/opt/homebrew/bin:/usr/local/bin:/opt/local/bin:/usr/bin:/bin'
_READ_TIMEOUT = 15

# Git asks to store after successful authentication and erase after rejection.
# Forward only the first get. The markers contain no credential or diagnostic data.
_READ_ONLY_HELPER = '''!f() {
    if test "$1" = get; then
        if test -e "$HOME/requested"; then
            : > "$HOME/repeated"
            printf 'quit=true\\n'
        else
            : > "$HOME/requested"
            HOME="$BINDKIT_KEYCHAIN_HOME" "$BINDKIT_OSXKEYCHAIN" get 2>/dev/null || {
                : > "$HOME/helper-error"
                printf 'quit=true\\n'
            }
        fi
    fi
}; f'''

_FAILURES = {
    'credentials_missing': '钥匙串未提供该账号的凭据。请更新密码或令牌后再测试。',
    'auth_or_access_denied': '认证失败，或该账号无权读取仓库。请核对仓库地址、账号、凭据有效期和读取权限。',
    'forbidden': '远端拒绝了读取请求（HTTP 403）。请检查账号权限和服务端访问策略。',
    'network_error': '无法连接 Git 远端。请检查主机名、端口、网络和 VPN。',
    'tls_error': 'HTTPS 安全连接失败。请检查服务端证书、证书链和系统信任设置。',
    'timeout': '读取测试超时且已停止。请检查网络和钥匙串访问权限。',
    'keychain_unavailable': 'Git 无法读取钥匙串。请检查钥匙串是否已解锁，并允许原生 Git 助手访问。',
    'read_error': 'Git 未能完成读取。请检查远端地址是否正确，是否需要重定向。',
}


def _environment(home):
    # An allowlist keeps local helpers, rewrites, proxies, TLS overrides, .netrc and tracing out.
    return {'HOME': str(home), 'PATH': _SYSTEM_PATH, 'LC_ALL': 'C',
            'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
            'GIT_CEILING_DIRECTORIES': str(home.parent),
            'GIT_ALLOW_PROTOCOL': 'https', 'GIT_TERMINAL_PROMPT': '0',
            'GIT_ASKPASS': '/usr/bin/false', 'SSH_ASKPASS': '/usr/bin/false'}


def _run(args, cwd, env, timeout):
    # A large repository can advertise many refs. Keep only a bounded tail in memory, never on disk.
    deadline = time.monotonic() + timeout
    output = [b'', b'']
    head = False
    with subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True) as proc:
        try:
            with selectors.DefaultSelector() as streams:
                streams.register(proc.stdout, selectors.EVENT_READ, 0)
                streams.register(proc.stderr, selectors.EVENT_READ, 1)
                while streams.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not (events := streams.select(remaining)):
                        raise subprocess.TimeoutExpired(args, timeout)
                    for key, _ in events:
                        data = os.read(key.fd, 65536)
                        if not data:
                            streams.unregister(key.fileobj)
                            continue
                        i = key.data
                        if i == 0 and not head:
                            head = b'\tHEAD\n' in output[0][-5:] + data
                        output[i] = (output[i] + data)[-16384:]
            rc = proc.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            # Git can exit while its transport or credential helper still owns a pipe.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
    return rc, output[0], output[1], head


def _keychain_tools(home, env, repo, for_store=False):
    if sys.platform != 'darwin':
        raise GitError('unsupported', '当前仅支持 macOS 的 Git 钥匙串助手 osxkeychain。', 501)
    git = resolve_git(repo)
    unavailable = GitError('keychain_unavailable', '当前 Git 无法使用 osxkeychain。请安装带此助手的 macOS Git。', 503)
    try:
        rc, output, _, _ = _run([git, '--exec-path'], home, env, 4)
        exec_path = os.fsdecode(output.rstrip(b'\r\n'))
        if rc or not os.path.isabs(exec_path) or os.pathsep in exec_path or '\x00' in exec_path:
            raise unavailable
        root = Path(repo).resolve() if repo else None
        if root and Path(exec_path).resolve().is_relative_to(root):
            raise unavailable
        env['GIT_EXEC_PATH'] = exec_path
        trusted = {Path(p).resolve() for p in [exec_path, *_SYSTEM_PATH.split(os.pathsep)]}
        # Match the real Git search order, including relative PATH entries, but never run an
        # untrusted helper that would shadow the installed one in the user's normal Git command.
        for folder in [exec_path, *os.get_exec_path()]:
            helper = shutil.which('git-credential-osxkeychain', path=str((root or Path.cwd()) / folder))
            if not helper:
                continue
            if (not os.path.isabs(folder) or Path(folder).resolve() not in trusted
                    or (root and Path(helper).resolve().is_relative_to(root))):
                raise GitError('keychain_unavailable', '当前 Git 优先找到非安装目录中的 osxkeychain。请检查 Git 安装和 PATH。', 503)
            if folder != exec_path:
                env['PATH'] = folder + os.pathsep + env['PATH']
            break
        else:
            raise unavailable
        # Native Git's no-argument usage check exits before reading stdin or calling Keychain.
        rc, out, err, _ = _run([git, 'credential-osxkeychain'], home, env, 4)
        if not rc or b'git credential-osxkeychain' not in (out + err).lower():
            raise unavailable
    except (OSError, subprocess.TimeoutExpired):
        raise unavailable from None

    try:
        status = ctypes.CDLL('/System/Library/Frameworks/Security.framework/Security').SecKeychainGetStatus
        status.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32))
        status.restype = ctypes.c_int32
        flags = ctypes.c_uint32()
        if status(None, ctypes.byref(flags)):
            raise GitError('keychain_unavailable', '无法访问当前用户的默认钥匙串。请检查登录钥匙串设置。', 503)
        if not flags.value & 1:
            raise GitError('keychain_unavailable', '默认钥匙串已锁定。请先在 macOS 上解锁钥匙串。', 503)
        if not flags.value & 2:
            raise GitError('keychain_unavailable', '当前进程无权读取默认钥匙串。请检查 macOS 钥匙串权限。', 503)
        if for_store and not flags.value & 4:
            raise GitError('keychain_unavailable', '当前进程无权写入默认钥匙串，无法保存首次认证。请检查 macOS 钥匙串权限。', 503)
    except (AttributeError, OSError):
        raise GitError('keychain_unavailable', 'macOS 钥匙串服务不可用。请检查系统钥匙串设置。', 503) from None
    return git, helper


def require_keychain(repo=None) -> None:
    """Check Git helper discovery and default keychain status without querying any item."""
    try:
        with tempfile.TemporaryDirectory(prefix='bindkit-git-') as directory:
            home = Path(directory)
            _keychain_tools(home, _environment(home), repo, for_store=True)
    except OSError:
        raise GitError('keychain_unavailable', '无法准备 Git 钥匙串检查。请检查本机临时目录权限。', 503) from None


def store_web(repo, site, username, password, path=''):
    """Write only to the trusted native helper. Its stdin uses Git's line protocol."""
    scheme, host = site.split('://')
    fields = ['protocol=' + scheme, 'host=' + host, 'username=' + username]
    if path:
        fields.append('path=' + path)
    fields.append('password=' + password)
    try:
        with tempfile.TemporaryDirectory(prefix='bindkit-git-') as directory:
            home = Path(directory)
            env = _environment(home)
            _, helper = _keychain_tools(home, env, repo, for_store=True)
            env['HOME'] = str(Path.home())
            subprocess.run([helper, 'store'], input=('\n'.join(fields) + '\n\n').encode(),
                           env=env, cwd=home, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=30, check=True)
    except (OSError, subprocess.SubprocessError):
        raise GitError('GIT_STORE_FAILED', '凭据未能保存到 macOS 钥匙串，请检查解锁状态和写入权限。', 503) from None


def _failure(stderr):
    # LC_ALL=C makes Git's diagnostics stable. Never expose remote text, URLs, refs, or stderr.
    diag = b'\n'.join(line.lower() for line in stderr.splitlines()
                      if line.startswith((b'fatal:', b'error:')))
    diag = re.sub(rb"'[^'\n]*'", b"''", diag)  # URLs can contain words like "timeout".
    if any(part in diag for part in (b'terminal prompts disabled', b'unable to get password',
                                     b'unable to get username', b'could not read password',
                                     b'could not read username')):
        return 'credentials_missing'
    if b'error: 403' in diag or b'http 403' in diag:
        return 'forbidden'
    if (b'authentication failed' in diag or b'error: 401' in diag
            or b'error: 404' in diag or b'access denied' in diag):
        return 'auth_or_access_denied'
    if b'timed out' in diag or b'timeout' in diag:
        return 'timeout'
    if any(part in diag for part in (b'could not resolve', b"couldn't resolve", b"couldn't connect",
                                     b'failed to connect', b'connection refused', b'connection reset',
                                     b'network is unreachable', b'empty reply from server')):
        return 'network_error'
    if any(part in diag for part in (b'certificate', b'ssl', b'tls')):
        return 'tls_error'
    if b'repository' in diag and b'not found' in diag:
        return 'auth_or_access_denied'
    return 'read_error'


def test_read(repo: str, url: str, username: str, use_http_path: bool) -> dict:
    """Test only upload-pack reference advertisement, within the chosen repository's working directory."""
    try:
        url, username = safe_web(url), safe_username(username)
        if urlsplit(url).username not in (None, username):
            raise GitError('username_conflict', '远端 URL 中的用户名与所选账号不一致。请先核对账号。')
        with tempfile.TemporaryDirectory(prefix='bindkit-git-') as directory:
            home = Path(directory)
            env = _environment(home)
            env['GIT_ALLOW_PROTOCOL'] = urlsplit(url).scheme
            git, helper = _keychain_tools(home, env, repo)
            # An explicit, empty Git directory prevents the selected repository's arbitrary config
            # from controlling the network process, while preserving its actual working directory.
            gitdir = home / 'isolated.git'
            (gitdir / 'objects').mkdir(parents=True)
            (gitdir / 'refs').mkdir()
            (gitdir / 'HEAD').write_text('ref: refs/heads/main\n')
            env.update(GIT_DIR=str(gitdir), GIT_WORK_TREE=repo, BINDKIT_OSXKEYCHAIN=helper,
                       BINDKIT_KEYCHAIN_HOME=os.path.expanduser('~'))
            rc, out, err, head = _run(
                [git, '-c', 'credential.helper=', '-c', 'credential.helper=' + _READ_ONLY_HELPER,
                 '-c', 'credential.username=' + username,
                 '-c', 'credential.useHttpPath=' + ('true' if use_http_path else 'false'),
                 '-c', 'credential.interactive=false', '-c', 'http.followRedirects=false',
                 '-c', 'http.emptyAuth=false', 'ls-remote', '--quiet', '--', url], repo, env, _READ_TIMEOUT)
            if rc == 0:
                code, message = ('readable', '远端可读。') if head else (
                    ('no_head', '远端可读，已列出引用，但未公布 HEAD。') if out else
                    ('empty', '远端可读，未公布任何引用，可能是空仓库。'))
                account = ('已请求所选账号的钥匙串凭据。' if (home / 'requested').exists()
                           else '本次未请求钥匙串凭据，不能据此确认该账号的身份。')
                return {'status': code, 'message': message + account + '未测试推送权限。', 'readable': True}
            if (home / 'helper-error').exists():
                code = 'keychain_unavailable'
            elif (home / 'repeated').exists():
                code = 'auth_or_access_denied'
            else:
                code = _failure(err)
    except GitError as exc:
        return {'status': exc.code, 'message': exc.message, 'readable': False}
    except subprocess.TimeoutExpired:
        code = 'timeout'
    except OSError:
        code = 'read_error'
    return {'status': code, 'message': _FAILURES[code], 'readable': False}


def test_ssh(repo, url, command):
    try:
        with tempfile.TemporaryDirectory(prefix='bindkit-git-') as directory:
            home = Path(directory)
            env = _environment(home)
            env.update(GIT_ALLOW_PROTOCOL='ssh', GIT_SSH_VARIANT='ssh', GIT_SSH_COMMAND=command)
            if os.environ.get('SSH_AUTH_SOCK'):
                env['SSH_AUTH_SOCK'] = os.environ['SSH_AUTH_SOCK']
            rc, _, err, _ = _run([resolve_git(repo), 'ls-remote', '--quiet', '--', url],
                                 home, env, _READ_TIMEOUT)
            if not rc:
                return dict(status='readable', readable=True, message='SSH 远端可读。未测试推送权限。')
            if b'Host key verification failed' in err or b'REMOTE HOST IDENTIFICATION HAS CHANGED' in err:
                return dict(status='host_key', readable=False, message='主机密钥未知或已更改，请在本机核实 SSH 主机指纹后重试。')
            if b'Permission denied' in err or b'BindKit:' in err:
                return dict(status='ssh_auth', readable=False, message='SSH 认证失败。请核对登录名、公钥登记、钥匙串或服务端是否支持 SSH 密码。')
            code = _failure(err)
    except subprocess.TimeoutExpired:
        code = 'timeout'
    except OSError:
        code = 'read_error'
    return dict(status=code, readable=False, message=_FAILURES[code])
