"""Git's local core.sshCommand adapter. Only exact Git destinations use a binding."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

if __name__ == '__main__':
    # The installed command uses python -I. Never import modules from the checkout.
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from bindkit_askpass import MemoryAskpass
from bindkit_git_repo import GitError, account_target, safe_username, ssh_destination
from bindkit_vault import Vault, VaultError

SSH = '/usr/bin/ssh'


def credential_ref(site, username):
    return 'bindkit:git-ssh:' + hashlib.sha256((site + '\0' + username).encode()).hexdigest()


def store_password(site, username, password):
    try:
        Vault().set(credential_ref(site, username), password)
    except VaultError:
        raise GitError('GIT_SSH_VAULT', '无法写入 SSH 密码。请确认安装了 BindKit 钥匙串组件并已解锁。', 503) from None


def ssh_command(state_file, group):
    return shlex.join([sys.executable, '-I', str(Path(__file__).resolve()), str(state_file), group])


def match_binding(bindings, group, args):
    # OpenSSH transport as emitted by Git. Never forward arbitrary ssh options
    # to a connection using a stored password.
    if len(args) < 2:
        return None
    flags, dest, command = args[:-2], args[-2], args[-1]
    port = None
    while flags:
        if flags[0] in ('-4', '-6'):
            flags = flags[1:]
        elif flags[:2] == ['-o', 'SendEnv=GIT_PROTOCOL']:
            flags = flags[2:]
        elif len(flags) > 1 and flags[0] == '-p' and flags[1].isdigit() and port is None:
            port = int(flags[1])
            flags = flags[2:]
        else:
            return None
    for b in bindings:
        if b['group'] != group or not b.get('auth'):
            continue
        user, host, expected_port, path = ssh_destination(b['url'])
        actual_user, _, actual_host = dest.rpartition('@')
        if (user or '', host, expected_port) != (actual_user, actual_host.lower(), port):
            continue
        if command in (tool + " '" + path + "'" for tool in ('git-upload-pack', 'git-receive-pack', 'git-upload-archive')):
            return b
    return None


def run(state_file, group, args):
    if args[:1] == ['-G']:  # Git's variant probe, no network or keychain access.
        return 0
    state = json.loads(Path(state_file).read_text(encoding='utf-8'))
    binding = match_binding(state['bindings'].values(), group, args)
    if not binding:
        os.execv(SSH, [SSH, *args])
    user = safe_username(binding['username'])
    site, _ = account_target(binding['url'])
    options = ['-l', user, '-o', 'StrictHostKeyChecking=yes', '-o', 'ControlPath=none']
    if binding['auth'] == 'ssh_key':
        options += ['-o', 'BatchMode=yes', '-o', 'IgnoreUnknown=UseKeychain', '-o', 'UseKeychain=yes']
        if binding['identity']:
            options += ['-o', 'IdentitiesOnly=yes', '-i', binding['identity']]
        os.execv(SSH, [SSH, *options, *args])
    if binding['auth'] != 'ssh_password':
        raise ValueError()
    password = Vault().get(credential_ref(site, user))
    if not password:
        raise ValueError()
    # A saved SSH password must never be sent through a host alias, a proxy
    # command or a prompt for a different authentication method.
    options += ['-F', os.devnull, '-o', 'PreferredAuthentications=password',
                '-o', 'NumberOfPasswordPrompts=1']
    with MemoryAskpass(password) as broker:
        return subprocess.call([SSH, *options, *args], env=broker.env())


if __name__ == '__main__':
    try:
        sys.exit(run(sys.argv[1], sys.argv[2], sys.argv[3:]))
    except (OSError, ValueError, KeyError, VaultError, GitError):
        sys.exit('BindKit: SSH binding or Keychain unavailable. Check Git remotes in the local console.')
