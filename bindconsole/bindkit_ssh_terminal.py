"""SSH workers for a single bound alias. Web PTYs accept keys, agent shells accept commands."""
import base64
from contextlib import contextmanager
from datetime import datetime
import errno
import fcntl
import os
import pty
import re
import select
import shlex
import signal
import struct
import subprocess
import sys
import termios
import threading
import time
from types import SimpleNamespace
import uuid

from bindkit_orchestration import connection_context
from bindkit_sessions import SessionError


_LIMIT = 8 * 1024 * 1024
_PRIVATE_KEY_BEGIN = re.compile(r'-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----')


def _raise_gate(result):
    code = result.get('code') or 'AUTHZ_DENIED'
    rc = result.get('exit_code', {'APPROVAL_REQUIRED': 6, 'AUTHZ_DENIED': 5, 'SUDO_DENIED': 5}.get(code, 1))
    details = {k: result[k] for k in ('request_id', 'expires_at', 'hint', 'busy', 'started',
                                      'ai_review_reason', 'ai_review_message') if k in result}
    raise SessionError(code, result.get('message', '操作未获授权。'),
                       409 if code == 'APPROVAL_REQUIRED' else 403, dict(details, exit_code=rc))


class SSHTerminal:
    def __init__(self, ssh, alias, mode, options, emit):
        if mode not in ('agent', 'web') or not options.get('session_id'):
            raise SessionError('INVALID_REQUEST', 'SSH 会话类型或标识无效。')
        self.ssh, self.alias, self.mode = ssh, alias, mode
        self.sid, self.emit = options['session_id'], emit
        self.policy = ssh.load_policy_module(required=True)
        self.binding = self.revision = self.server = None
        self.opened = self.closed = self.persistent_shell = False
        self.login_uid = None
        self.last_status = 0
        self.proc = self.master = self.reader = None
        self.partials = {'out': bytearray(), 'err': bytearray()}
        self.private_key_end = {'out': None, 'err': None}
        self.banner = {'out': b'', 'err': b''}
        self.output_error = None
        self.root_shell = None
        self.root_id = self.root_until = None

    def _check_binding(self):
        if self.closed:
            raise SessionError('TERMINAL_CLOSED', 'SSH 终端已关闭。', 409)
        server = self.ssh.load_state()['servers'].get(self.alias)
        if not server or not self.ssh._connection_usable(server):
            self.close()
            raise SessionError('CONNECTION_UNAVAILABLE', '连接已删除或尚未验证。', 409)
        policy = self.policy.read_policy('ssh')
        if policy['corrupt']:
            self.close()
            raise SessionError('STATE_CORRUPT', 'SSH 策略不可读，请检查配置。', 403)
        binding = connection_context(server)
        revision = (policy['exists'], self.policy.policy_revision('ssh'))
        if self.binding is not None and (binding != self.binding or revision != self.revision):
            self.close()
            raise SessionError('CONNECTION_CHANGED', '连接或策略已变化，请重新打开终端。', 409)
        self.binding, self.revision, self.server = binding, revision, server

    def check_alive(self):
        if self.closed:
            return False
        if self.binding is not None:
            try:
                self._check_binding()
            except SessionError:
                return False
        if self.mode == 'agent' and self.proc and self.proc.poll() is not None:
            self.close()
        if self.root_shell and not self.root_shell.check_alive():
            self.end_root()
        if self.root_id and (time.time() >= self.root_until or
                not self.policy.agent_root_authorized(self.policy.get_approval('ssh', self.root_id))):
            self.close()
        return not self.closed

    def end_root(self):
        shell, self.root_shell = self.root_shell, None
        shell.close()
        self.policy.end_agent_root(shell.root_id, self.sid, self.alias, 'ai', 'Agent root shell 已关闭')
        self.emit('\r\n[Agent 限时 root 已结束，恢复原登录身份]\r\n')

    def _start_root(self, gate, timeout):
        """Reserve one human decision for one verified login, separate from the restricted shell."""
        shell = SSHTerminal(self.ssh, self.alias, 'agent', {'session_id': self.sid}, self.emit)
        shell.root_id = gate['consumed_approval']
        shell.root_until = datetime.fromisoformat(gate['agent_root_expires_at']).timestamp()
        shell.binding, shell.revision = self.binding, self.revision
        started = False
        try:
            shell._check_binding()
            privilege = self.ssh._extension_module('bindkit_privilege', required=True)
            vault = self.ssh._extension_module('bindkit_vault', required=True).Vault()
            with self._transport() as transport:
                started = None
                result = privilege.execute_plan(self.ssh, self.server, {}, vault, transport=transport,
                    login_shell=shell, record=self.record, timeout=min(timeout, shell.root_until - time.time()))
                started = result['started']
        finally:
            try:
                self.policy.finish_approval('ssh', shell.root_id, gate['approval_lease'], started)
            except Exception:
                shell.close()
                raise SessionError('APPROVAL_FINALIZATION_FAILED', '授权状态保存失败，已关闭 root 连接，请核对记录。', 500) from None
        if started is False:
            return result
        if started is None or not shell.check_alive():
            self.policy.end_agent_root(shell.root_id, self.sid, self.alias, 'ai', '未能确认 root 连接，已结束授权')
            if started is None:
                return result
            raise SessionError('AGENT_ROOT_ENDED', 'root 授权已结束或登录连接已关闭。', 409)
        if self.root_shell:
            self.end_root()
        self.root_shell = shell
        self.emit('[Agent 限时 root 至 ' + gate['agent_root_expires_at'] + ']\r\n')
        return result

    def run_root(self, command, source, data, timeout, *, login, gate=None):
        start = time.monotonic()
        self.record_command(command, 'root')
        result = self._start_root(gate, timeout) if gate else {
            'exit_code': 0, 'stdout': '', 'stderr': '', 'started': True, 'authenticated': True, 'error': None}
        shell = self.root_shell
        if shell and not login and result['started']:
            self.policy.audit('ssh', 'ai', self.alias, 'agent_root_exec', 'allow', request_id=shell.root_id,
                              target=command, note='root · ' + self.sid)
            if command.strip() in ('exit', 'logout'):
                self.end_root()
            else:
                rc, out, err = shell.run_shell(source, data, timeout)
                result.update(exit_code=rc, stdout=out, stderr=err)
                if shell.closed:
                    self.end_root()
        result.update(alias=self.alias, host=self.server['host'], user=self.server['user'], command=command,
                      target_user='root', duration_ms=int((time.monotonic() - start) * 1000),
                      persistent_shell=bool(self.root_shell))
        if self.root_shell:
            result['agent_root_expires_at'] = datetime.fromtimestamp(shell.root_until).astimezone().isoformat(timespec='seconds')
        (shell or self).finish_output(result)
        return result

    def handle(self, action, payload):
        self._check_binding()
        if action == 'open':
            if self.mode == 'web' and not self.opened:
                self._open_web()
            self.opened = True
            return {}
        if self.mode == 'agent':
            if action != 'exec':
                raise SessionError('AUTHZ_DENIED', 'Agent 会话只接受经过策略检查的命令。', 403)
            command = payload.get('command')
            batch = payload.get('batch')
            if not isinstance(command, str) or '\x00' in command or (batch is None and not command.strip()):
                raise SessionError('INVALID_REQUEST', '请提供完整的执行命令。')
            timeout = payload.get('timeout', 120)
            if type(timeout) not in (int, float) or not 0 < timeout <= 86400:
                raise SessionError('INVALID_REQUEST', '超时必须在 0 到 86400 秒之间。')
            data = None
            if 'stdin' in payload:
                try:
                    data = base64.b64decode(payload['stdin'], validate=True)
                except (TypeError, ValueError):
                    raise SessionError('INVALID_REQUEST', '命令输入编码无效。') from None
                if len(data) > _LIMIT:
                    raise SessionError('INVALID_REQUEST', '命令输入超过 8 MiB。')
            args = SimpleNamespace(name=self.alias, timeout=timeout, as_user=payload.get('as_user'))
            result = self.ssh._execute_ssh(args, self.server, command, data, batch, self)
            if result.get('decision') in ('deny', 'ask'):
                if result.get('code') != 'INVALID_REQUEST':
                    for step in batch if isinstance(batch, list) else [command]:
                        self.record_command(step, args.as_user if isinstance(args.as_user, str) else None)
                decision = '待审批' if result['decision'] == 'ask' else '已拒绝'
                request = ' ' + result['request_id'] if result.get('request_id') else ''
                self.emit('[' + decision + '，尚未执行' + request + ']\r\n')
                _raise_gate(result)
            return result
        if not self.opened or self.master is None:
            raise SessionError('TERMINAL_NOT_OPEN', '请先打开已获授权的网页终端。', 409)
        if action == 'resize':
            cols, rows = payload.get('cols'), payload.get('rows')
            if type(cols) is not int or type(rows) is not int or not (2 <= cols <= 500 and 2 <= rows <= 300):
                raise SessionError('INVALID_REQUEST', '终端尺寸无效。')
            fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))
            return {}
        if action == 'input':
            try:
                data = base64.b64decode(payload['data'], validate=True)
            except (KeyError, TypeError, ValueError):
                raise SessionError('INVALID_REQUEST', '终端输入编码无效。') from None
            if len(data) > 65536:
                raise SessionError('INVALID_REQUEST', '单次终端输入超过 64 KiB。')
            # Only the PTY's output reaches the recording. Never echo or log these bytes.
            try:
                view = memoryview(data)
                while view:
                    count = os.write(self.master, view)
                    view = view[count:]
            except OSError:
                self.close()
                raise SessionError('TERMINAL_CLOSED', '终端输入中断，请核对远端状态。', 409) from None
            return {}
        raise SessionError('AUTHZ_DENIED', '网页 SSH 终端只接受键盘输入与尺寸调整。', 403)

    @contextmanager
    def _transport(self):
        server = self.server
        if self.ssh._is_password(server):
            module = self.ssh._extension_module('bindkit_password', required=True)
            with module.transport(self.ssh, server) as (argv, env):
                yield self._ssh_argv(argv), env
        else:
            argv = self.ssh.ssh_with_key(server['host'], server['user'], server.get('port', 22),
                                         server['key'], server.get('certificate'))
            yield self._ssh_argv(argv), None

    def _ssh_argv(self, argv):
        # No local SSH escapes, forwarding, or pre-existing master from a different identity.
        return [argv[0], '-tt' if self.mode == 'web' else '-T', '-e', 'none',
                '-o', 'ControlPath=none', '-o', 'ClearAllForwardings=yes', '-o', 'ForwardAgent=no',
                '-o', 'PermitLocalCommand=no', *argv[1:]]

    def _open_web(self):
        gate = self.policy.gate_ssh(self.alias, '打开可交互提权的网页终端（sudo -i）', requester='web',
            context={'operation': 'terminal_open', 'managed': True, 'session_id': self.sid,
                     'target_user': self.server['user'], 'connection': self.binding})
        if gate['decision'] != 'allow':
            _raise_gate(gate)
        started = False
        try:
            self._check_binding()
            nonce = uuid.uuid4().hex
            script = "printf '\\036%s:web\\037' " + nonce + '; exec "${SHELL:-/bin/sh}" -il'
            with self._transport() as (argv, env):
                self.master, slave = pty.openpty()
                try:
                    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 80, 0, 0))
                    # Attach the controlling terminal after setsid without preexec_fn in a threaded worker.
                    attach = 'import fcntl,os,sys,termios; fcntl.ioctl(0,termios.TIOCSCTTY,0); os.execvp(sys.argv[1],sys.argv[1:])'
                    self.proc = subprocess.Popen([sys.executable, '-I', '-c', attach, *argv, 'sh -c ' + shlex.quote(script)],
                        stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
                        env=dict(env if env is not None else os.environ, TERM='xterm-256color'))
                finally:
                    os.close(slave)
                started = None
                self._read_ready(nonce, 25)
                started = True
            self.reader = threading.Thread(target=self._read_pty, name='bindkit-ssh-pty', daemon=True)
            self.reader.start()
        except Exception:
            self.close()
            raise
        finally:
            if gate.get('approval_lease'):
                self.policy.finish_approval('ssh', gate['consumed_approval'], gate['approval_lease'], started=started)

    def _read_pty(self):
        master = self.master
        try:
            while True:
                data = os.read(master, 32768)
                if not data:
                    break
                self.emit(data)
        except OSError as exc:
            if exc.errno not in (errno.EBADF, errno.EIO):
                raise
        finally:
            self.closed = True

    def prepare_shell(self, timeout):
        if self.login_uid is not None:
            return
        nonce = uuid.uuid4().hex
        # The kernel prevents this ordinary shell (and its descendants) gaining privileges via sudo/setuid.
        # Root logins and systems without this facility use a fresh checked command every time.
        shell = ('nnp=0\nif [ -r /proc/self/status ]; then\n'
                 'while read -r field value rest; do if [ "$field" = NoNewPrivs: ]; then nnp=$value; break; fi; done </proc/self/status\nfi\n'
                 'if [ "$EUID" = 0 ] || [ "$nnp" != 1 ]; then builtin printf \'\\036%s:once:%s\\037\' '
                 + nonce + ' "$EUID"; exit; fi\n'
                 'exec 3>&1 4>&2\nbuiltin printf \'\\036%s:shell:%s\\037\' ' + nonce
                 + ' "$EUID"\nexec bash --noprofile --norc -s')
        script = ('uid=$(id -u) || exit 125\ncase "$uid" in ""|*[!0-9]*) exit 125;; esac\n'
                  'unset ENV BASH_ENV\n'
                  'if [ "$uid" != 0 ] && command -v bash >/dev/null && command -v base64 >/dev/null '
                  '&& command -v setpriv >/dev/null && setpriv --no-new-privs -- true; then\n'
                  'exec setpriv --no-new-privs -- bash --noprofile --norc -c ' + shlex.quote(shell)
                  + "\nfi\nprintf '\\036%s:once:%s\\037' " + nonce + ' "$uid"')
        try:
            with self._transport() as (argv, env):
                self.proc = subprocess.Popen([*argv, 'sh -c ' + shlex.quote(script)], env=env,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
                ready = self._read_ready(nonce, min(25, timeout))
            kind, uid = ready.split(':')
            self.login_uid = int(uid)
            self.persistent_shell = kind == 'shell' and self.login_uid != 0
            if not self.persistent_shell:
                self._stop_process()
        except Exception:
            self.close()
            raise

    def _read_ready(self, nonce, timeout):
        web = self.master is not None
        out = self.master if web else self.proc.stdout.fileno()
        streams = {out: 'out'}
        if not web:
            streams[self.proc.stderr.fileno()] = 'err'
        buffers = {'out': bytearray(), 'err': bytearray()}
        marker = re.compile(b'\x1e' + nonce.encode() + br':(web|(?:shell|once):[0-9]+)\x1f')
        deadline = time.monotonic() + timeout
        while streams and time.monotonic() < deadline:
            readable, _, _ = select.select(list(streams), [], [], max(0, deadline - time.monotonic()))
            for fd in readable:
                try:
                    data = os.read(fd, 32768)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    data = b''
                if not data:
                    del streams[fd]
                    continue
                buf = buffers[streams[fd]]
                buf.extend(data)
                if len(buf) > _LIMIT:
                    raise SessionError('OUTPUT_LIMIT', 'SSH 启动输出超过限制。', 502)
                if fd == out:
                    match = marker.search(buf)
                    if match:
                        kind = match.group(1).decode('ascii')
                        del buf[match.start():match.end()]
                        if web:
                            if buf: self.emit(bytes(buf))
                        else:
                            self.banner = {k: bytes(v) for k, v in buffers.items()}
                        return kind
        raise SessionError('SSH_SESSION_FAILED', 'SSH 会话未能启动，请在连接页面检查认证与远端 shell。', 502)

    def record_command(self, command, identity=None):
        label = ('[' + identity + '] ') if identity else ''
        self.emit(self.policy.redact(label + '$ ' + command) + '\r\n')

    def record(self, stream, data, secret=None):
        pending = self.partials[stream]
        if data is None:
            end = len(pending)
        else:
            pending.extend(data)
            end = max(pending.rfind(b'\n'), pending.rfind(b'\r')) + 1
        value = bytes(pending[:end]).decode('utf-8', 'replace')
        del pending[:end]
        if secret:
            value = value.replace(secret, '[REDACTED]')
        while value:
            footer = self.private_key_end[stream]
            if footer:
                _, found, value = value.partition(footer)
                if not found:
                    return
                self.private_key_end[stream] = None
            match = _PRIVATE_KEY_BEGIN.search(value)
            if not match:
                self.emit(self.policy.redact(value))
                return
            self.emit(self.policy.redact(value[:match.start()]) + '[REDACTED]')
            self.private_key_end[stream] = '-----END ' + match.group(1) + '-----'
            value = value[match.end():]

    def finish_output(self, result):
        for stream in self.partials:
            self.record(stream, None)
        if self.output_error is not None:
            result.update(error=self.output_error, started=None)
            self.output_error = None
        if result.get('error'):
            self.emit('\r\n' + result['error']['code'] + ' ' + result['error']['message'])
        self.emit('\r\n[exit %d]\r\n' % result['exit_code'])

    def run_shell(self, command, stdin_data, timeout):
        nonce = uuid.uuid4().hex
        invoke = 'builtin eval ' + shlex.quote(command)
        script = invoke + ' </dev/null'
        if stdin_data:
            # read consumes data separately from shell source, including when -v or -x is active.
            encoded = base64.b64encode(stdin_data).decode('ascii')
            var = '__bindkit_input_' + nonce
            script = ('IFS= builtin read -r ' + var + '\n' + encoded + '\n{ unset ' + var
                      + '; (exit ' + str(self.last_status) + '); ' + invoke
                      + '; } < <({ set +xv; builtin printf %s "$' + var + '" | command -p base64 -d; } 2>/dev/null)')
        packet = (script
                  + "\n( rc=$?; builtin printf '\\036" + nonce + ":%d\\037' \"$rc\" >&3; "
                  + "builtin printf '\\036" + nonce + ":0\\037' >&4; exit \"$rc\" )\n").encode()
        view = memoryview(packet)
        sources = {self.proc.stdout.fileno(): 'out', self.proc.stderr.fileno(): 'err'}
        writer = self.proc.stdin.fileno()
        os.set_blocking(writer, False)
        prefix = b'\x1e' + nonce.encode() + b':'
        marker = re.compile(prefix + br'([0-9]{1,3})\x1f')
        waiting = {'out': b'', 'err': b''}
        capture = {key: bytearray(val) for key, val in self.banner.items()}
        for key, val in self.banner.items():
            self.record(key, val)
        self.banner = {'out': b'', 'err': b''}
        deadline = time.monotonic() + timeout
        code = None
        completed = set()
        check_at = time.monotonic() + 1
        while sources:
            remaining = deadline - time.monotonic()
            if self.root_id:
                if time.monotonic() >= check_at or time.time() >= self.root_until:
                    if not self.check_alive():
                        self.output_error = {'code': 'AGENT_ROOT_ENDED', 'message': 'root 授权或连接已结束，请核对远端执行状态。'}
                        code = 255
                        break
                    check_at = time.monotonic() + 1
                remaining = min(remaining, 1, self.root_until - time.time())
            if remaining <= 0:
                self.close()
                self.output_error = {'code': 'EXECUTION_TIMEOUT', 'message': '命令超时，会话已结束，请核对已执行步骤。'}
                code = 124
                break
            readable, writable, _ = select.select(list(sources), [writer] if view else [], [], remaining)
            if writable:
                try:
                    size = os.write(writer, view[:32768])
                    view = view[size:]
                except BrokenPipeError:
                    view = view[len(view):]
            for fd in readable:
                label = sources[fd]
                chunk = os.read(fd, 32768)
                data = waiting[label] + chunk
                match = marker.search(data)
                if match:
                    shown = data[:match.start()]
                    if label == 'out':
                        code = int(match.group(1))
                    completed.add(label)
                    del sources[fd]
                    tail = data[match.end():]
                    if tail:
                        self.record(label, tail)
                    waiting[label] = b''
                elif not chunk:
                    shown, waiting[label] = data, b''
                    del sources[fd]
                else:
                    # Only withhold the possible partial frame, so newline output can be tailed immediately.
                    pos = data.rfind(b'\x1e')
                    piece = data[pos:] if pos >= 0 else b''
                    if piece and (prefix.startswith(piece) or (piece.startswith(prefix) and len(piece) <= len(prefix) + 3)):
                        shown, waiting[label] = data[:pos], piece
                    else:
                        shown, waiting[label] = data, b''
                capture[label].extend(shown)
                if len(capture['out']) + len(capture['err']) > _LIMIT:
                    self.close()
                    self.output_error = {'code': 'OUTPUT_LIMIT', 'message': '输出超过 8 MiB，请核对远端执行状态。'}
                    code = 255
                    sources.clear()
                    break
                self.record(label, shown)
        if len(completed) < 2 and not self.closed:
            # An explicit shell exit returns the remote status; a lost transport is never replayed.
            rc = self.proc.wait(timeout=2)
            code = rc if 0 <= rc <= 255 else 255
            if code == 255:
                self.output_error = {'code': 'EXECUTION_STATE_UNKNOWN', 'message': 'SSH 连接中断，请核对远端执行状态。'}
            self.close()
        self.last_status = code
        return code, capture['out'].decode('utf-8', 'replace'), capture['err'].decode('utf-8', 'replace')

    def _stop_process(self):
        proc = self.proc
        self.proc = None
        if proc is None:
            return
        if proc.poll() is None:
            try:
                # Darwin may report EPERM for a just-exited, unreaped group.
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except PermissionError:
                    proc.terminate()
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                proc.kill()
            except ProcessLookupError:
                pass
        proc.wait()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None: stream.close()

    def close(self):
        self.closed = True
        if self.root_shell:
            self.end_root()
        self._stop_process()
        if self.reader and self.reader is not threading.current_thread():
            self.reader.join(timeout=1)
        if self.master is not None:
            os.close(self.master)
            self.master = None
