"""Trusted CLI adapters for immutable connection context and bounded AI review."""
import hashlib
import json
import re
import shlex
import os
from pathlib import Path


def _bounded_file(path, maximum=2 * 1024 * 1024):
    try:
        with path.open('rb') as handle:
            data = handle.read(maximum + 1)
        if len(data) > maximum: raise ValueError('Connection configuration exceeds bound')
        return data
    except FileNotFoundError:
        return b''


def ssh_transport_context(record):
    alias = record.get('via_ssh') if record.get('via') == 'ssh' else None
    if record.get('via') == 'docker' and ':' in str(record.get('docker_exec') or ''):
        alias = str(record['docker_exec']).split(':', 1)[0]
    if not alias: return None
    ssh_home = Path(os.path.expanduser('~')) / '.ssh'
    state_data = _bounded_file(ssh_home / 'sshbind' / 'servers.json')
    state = json.loads(state_data) if state_data else {}
    server = state.get('servers', {}).get(str(alias))
    config = _bounded_file(ssh_home / 'config')
    indirect = bool(re.search(rb'(?im)^\s*(?:Include|Match)\s', config))
    return {'alias': str(alias), 'managed_connection': connection_context(server) if server else None,
            'config_digest': hashlib.sha256(config).hexdigest(),
            'requires_human': indirect or not bool(server)}


def connection_context(record, tool='ssh'):
    fields = ('id', 'revision', 'host', 'port', 'user')
    result = {field: record.get(field) for field in fields}
    if tool == 'ssh':
        identity = {field: record.get(field) for field in
                    ('key', 'fingerprint', 'certificate', 'created_at', 'sudo_auth', 'sudo_credential_ref',
                     'auth_type', 'login_credential_ref', 'encrypted_login_ref')}
        if record.get('login_credential_binding'):
            identity['login_credential_binding'] = record['login_credential_binding']
    else:
        identity = {field: record.get(field) for field in
                    ('engine', 'database', 'file', 'via', 'via_ssh', 'docker_exec', 'config_file')}
        result.update({field: record.get(field) for field in ('engine', 'database', 'via')})
        transport = ssh_transport_context(record)
        identity['ssh_transport'] = transport
        result['transport_requires_human'] = bool(transport and transport['requires_human'])
    # Bind local key/transport references without exposing them in approvals or model payloads.
    result['identity_digest'] = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(',', ':'), default=str).encode()).hexdigest()
    return result


_SECURITY_OPERATION = re.compile(
    r'(?i)(?:\.bindconsole|\.ssh/(?:sshbind|authorized_keys)|\.dbbind|'
    r'\b(?:sudoers|authorized_keys|shadow|passwd|chpasswd|visudo|usermod|useradd|userdel|groupmod|gpasswd)\b|'
    r'\b(?:sshbind|dbbind)\s+(?:add|adopt|remove|import|config)|'
    r'\b(?:policy\.json|approvals?|credentials?|passwords?)\b)')


def protected_operation(command):
    # SQL and the literal HTTP exception retain their original conservative checks.
    command = command or ''
    if re.search(r'[\\`$*?\[\]{}]', command): return True
    try:
        words = shlex.split(command)
    except ValueError:
        return True
    if any(re.fullmatch(r'(?:ba|da|z|k|fi)?sh|python[0-9.]*|perl|ruby|node|env|eval|source|exec|command|xargs|find', os.path.basename(word)) for word in words):
        return True
    normalized = ' '.join(words)
    return bool(_SECURITY_OPERATION.search(command) or _SECURITY_OPERATION.search(normalized))


def _destructive_target(text):
    if re.search(r'(?<![\w.-])(?:mkfs(?:\.\w+)?|wipefs|blkdiscard|shred)\b'
                 r'|\b(?:rmtree|remove_all|RemoveAll)\s*\(|(?:>|\btee)\s*/dev/(?:sd|vd|nvme|mapper/|disk)'
                 r'|\bdd\b[^;&|]*\bof=/dev/(?!null\b)|\bfind\b[^;&|]*\s-delete\b'
                 r'|\b(?:zpool|zfs)\s+destroy\b|\bdocker\s+(?:volume\s+(?:rm|prune)|system\s+prune\b[^;&|]*--volumes)', text):
        return True
    for match in re.finditer(r'(?<![\w.-])(rm|rmdir|unlink)\s+([^;&|)]*)', text):
        args = match[2].split()
        recursive = match[1] == 'rmdir' or any(
            a in ('--recursive', '--dir') or re.fullmatch(r'-[a-zA-Z]*[rRd][a-zA-Z]*', a) for a in args)
        paths = [a for a in args if not a.startswith('-')]
        # Only literal children of temporary storage qualify for automatic recursive cleanup.
        # NAS data volumes under /tmp/zfsv* are persistent.
        if recursive and (not paths or any(
                not re.fullmatch(r'/(?:var/)?tmp/(?!zfsv|mnt(?:/|$))[\w.-]+(?:/[\w.-]+)*/?', p)
                or any(part in ('.', '..') for part in p.split('/')) for p in paths)):
            return True
        if any(re.match(r'^/(?:$|[*?]|(?:boot|etc|root|home|usr|bin|lib\d*|sbin|var|data|srv|www|mnt|opt|tmp/zfsv\w*)(?:$|/.*[*?]))',
                        os.path.normpath(p)) for p in paths):
            return True
    return False


def ssh_review_reason(command, stdin_data=None):
    """Keep destructive targets local. Shell syntax alone is not a risk decision."""
    try:
        text = ' '.join(shlex.split(command))
    except ValueError:
        return 'protected_operation'
    if _destructive_target(text):
        return 'critical_operation'
    if (_SECURITY_OPERATION.search(command) or _SECURITY_OPERATION.search(text)
            or re.search(r'(?:/etc/[^/ ]*|\.ssh/[^ ]*)[*?{}\[\]]|(?:^|[;&|])\s*[$]|(?:^|\s)(?:eval|source)\s', text)):
        return 'protected_operation'
    if stdin_data and not re.fullmatch(
            r'(?:umask [0-7]+\s*&&\s*)?(?:/(?:usr/)?bin/)?(?:cat(?:\s*>>?\s*[\w./-]+)?|tee\s+(?:-a\s+)?[\w./-]+)'
            r'(?:\s*&&\s*(?:sha256sum|stat|wc|ls) [\w./ -]+)?', text):
        # Script input is checked locally only. Never put its contents into the review queue.
        if _destructive_target(stdin_data.decode('utf-8', 'replace')):
            return 'critical_operation'
        return 'stdin_requires_human'
    return None


def review_gate(tool, gate, context, policy_module, recheck, reviewer=None):
    """AI cannot itself grant execution: only a fresh deterministic gate can."""
    if not gate or gate.get('decision') != 'ask' or gate.get('busy'):
        return gate
    if context.get('protected') is not False:
        return policy_module.defer_ai_review(tool, gate, context.get('protected_reason') or 'protected_operation')
    if gate.get('human_only'):
        return gate
    if context.get('hard_allowed') is not True:
        return policy_module.defer_ai_review(tool, gate, 'review_ineligible')
    try:
        request_id = gate.get('request_id')
        approval = policy_module.get_approval(tool, request_id)
        revision = policy_module.policy_revision(tool)
        if not approval or approval.get('status') != 'pending' or context.get('policy_revision') != revision:
            return policy_module.defer_ai_review(tool, gate, 'review_context_changed')
        supplied = dict(context, fingerprint=approval['fingerprint'])
        if reviewer is None:
            from bindkit_ai import review_and_decide
            reviewer = review_and_decide
        result = reviewer(tool, request_id, supplied, policy_module, timeout=20)
        if not isinstance(result, dict):
            result = {}
        current = policy_module.get_approval(tool, request_id) or {}
        if current.get('status') in ('rejected', 'denied'):
            return {'decision': 'deny', 'code': 'AUTHZ_DENIED', 'message': '该请求已被拒绝，请由人工检查后再决定下一步。',
                    'request_id': request_id, 'hint': '审批拒绝不会自动重试或新建替代审批。'}
        if current.get('status') == 'approved':
            decider = current.get('decided_by')
            if decider == 'web' or (decider == 'ai' and result.get('decision') == 'approve'
                                    and result.get('request_id') == request_id):
                admitted = policy_module.recheck_reviewed_approval(request_id, recheck, decided_by_ai=decider == 'ai')
                if tool == 'ssh' and decider == 'ai' and admitted.get('consumed_approval') == request_id:
                    admitted['approved_by'] = 'ai'
                return admitted
            return {'decision': 'deny', 'code': 'APPROVAL_CHANGED', 'request_id': request_id, 'exit_code': 1,
                    'message': '无法核对本次独立审核的决定，原操作未执行，请检查审批记录。'}
        reason = result.get('reason') if result.get('decision') == 'human' else 'review_unavailable'
    except Exception:
        reason = 'review_unavailable'
    return policy_module.defer_ai_review(tool, gate, reason)
