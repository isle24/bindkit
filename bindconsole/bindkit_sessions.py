"""Persistent CLI workers and private terminal recordings for the local OS user."""
import base64
import binascii
import hashlib
import hmac
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import closing

CHUNK = 64 * 1024
MAX_FRAME = 128 * 1024 * 1024
AGENT_ENV = ('BINDKIT_AGENT_ID', 'CODEX_THREAD_ID')


class SessionError(Exception):
    def __init__(self, code, message, status=400, details=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.details = details or {}


def agent_id():
    return next((os.environ[key] for key in AGENT_ENV if os.environ.get(key)), None)


def _digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def _send(sock, value):
    data = json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    if len(data) > MAX_FRAME:
        raise SessionError('OUTPUT_LIMIT', '终端消息超过大小限制。', 413)
    sock.sendall(struct.pack('!I', len(data)) + data)


def _receive(sock):
    with sock.makefile('rb') as stream:
        header = stream.read(4)
        if len(header) != 4:
            raise EOFError()
        size, = struct.unpack('!I', header)
        if size > MAX_FRAME:
            raise ValueError('Invalid terminal frame length')
        data = stream.read(size)
        if len(data) != size:
            raise EOFError()
    return json.loads(data)


class Registry:
    def __init__(self, runtime=None):
        self.runtime = Path(runtime or os.environ.get('BINDCONSOLE_HOME') or Path.home() / '.bindconsole').absolute()
        self.root = self.runtime / 'terminals'
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.catalog = self.root / 'sessions.sqlite3'
        os.close(os.open(self.catalog, os.O_CREAT | os.O_RDWR, 0o600))
        with closing(self.connect()) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY, tool TEXT, alias TEXT, mode TEXT, owner TEXT, scope TEXT,
                state TEXT, socket TEXT, created_at REAL, updated_at REAL, cols INTEGER, rows INTEGER
            )""")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS active_session
                ON sessions(tool,alias,mode,owner,scope) WHERE state != 'closed'""")

    def connect(self):
        db = sqlite3.connect(self.catalog, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        return db

    def get(self, tool, sid):
        with closing(self.connect()) as db:
            row = db.execute('SELECT * FROM sessions WHERE tool=? AND id=?', (tool, sid)).fetchone()
        if row is None:
            raise SessionError('NOT_FOUND', '终端会话不存在。', 404)
        return row

    def public(self, row, owner):
        data = {k: row[k] for k in ('id', 'alias', 'mode', 'state', 'created_at', 'updated_at', 'cols', 'rows')}
        data['writable'] = row['mode'] == 'web' and row['owner'] == owner and row['state'] == 'open'
        return data

    def list(self, tool, owner):
        with closing(self.connect()) as db:
            return [self.public(row, owner) for row in db.execute(
                "SELECT * FROM sessions WHERE tool=? ORDER BY state='closed', updated_at DESC", (tool,))]

    def log_path(self, sid):
        return self.root / (sid + '.tty')

    @staticmethod
    def scope(options):
        return _digest(json.dumps(options, sort_keys=True, separators=(',', ':')))

    def session(self, tool, cli, alias, mode, owner, options):
        scope = self.scope(options)
        with closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            found = db.execute("""SELECT * FROM sessions WHERE tool=? AND alias=? AND mode=?
                AND owner=? AND scope=? AND state!='closed'""", (tool, alias, mode, owner, scope)).fetchone()
            if found is not None:
                db.commit()
                return found
            sid = uuid.uuid4().hex
            # macOS has a 104-byte AF_UNIX path limit. The private, short directory
            # also keeps the local control socket inaccessible to other OS users.
            socket_dir = Path(tempfile.mkdtemp(prefix='bindkit-', dir='/tmp'))
            path = socket_dir / 'io'
            now = time.time()
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                    listener.bind(str(path))
                    os.chmod(path, 0o600)
                    listener.listen(16)
                    self.log_path(sid).touch(mode=0o600, exist_ok=False)
                    db.execute('INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                               (sid, tool, alias, mode, owner, scope, 'pending', str(path), now, now, 80, 24))
                    env = dict(os.environ, BINDCONSOLE_HOME=str(self.runtime))
                    for key in AGENT_ENV:
                        env.pop(key, None)
                    worker = subprocess.Popen(
                        [sys.executable, str(Path(__file__).resolve()), str(Path(cli).resolve()),
                         str(listener.fileno()), sid, tool, alias, mode, json.dumps(options)],
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        pass_fds=(listener.fileno(),), start_new_session=True, env=env)
                    threading.Thread(target=worker.wait, daemon=True).start()
                    db.commit()
            except (OSError, sqlite3.Error):
                self.log_path(sid).unlink(missing_ok=True)
                path.unlink(missing_ok=True)
                socket_dir.rmdir()
                raise SessionError('TERMINAL_UNAVAILABLE', '无法启动本机会话服务。', 503) from None
        return self.get(tool, sid)

    def mark_closed(self, row):
        with closing(self.connect()) as db:
            db.execute("UPDATE sessions SET state='closed',updated_at=? WHERE id=? AND state!='closed'",
                       (time.time(), row['id']))

    def retire_socket(self, row):
        self.mark_closed(row)
        path = Path(row['socket'])
        path.unlink(missing_ok=True)
        try:
            path.parent.rmdir()
        except FileNotFoundError:
            pass

    def request(self, row, action, payload, web_nonce=None):
        if row['state'] == 'closed':
            raise SessionError('TERMINAL_CLOSED', '终端会话已结束。', 409)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(10)
            try:
                sock.connect(row['socket'])
            except (FileNotFoundError, ConnectionRefusedError):
                self.retire_socket(row)
                raise SessionError('TERMINAL_CLOSED', '终端连接已断开。', 409) from None
            except OSError:
                raise SessionError('TERMINAL_UNAVAILABLE', '会话服务暂时不可用。', 503) from None
            try:
                sock.settimeout(float(payload.get('timeout') or 120) + 30)
                _send(sock, {'action': action, 'payload': payload, 'web_nonce': web_nonce})
                answer = _receive(sock)
            except socket.timeout:
                # The worker may still be running this request.
                raise SessionError('EXECUTION_STATE_UNKNOWN', '会话响应超时，请查看终端记录核对执行结果。', 504) from None
            except (OSError, ValueError, EOFError):
                # A lost response does not prove that this worker or its remote
                # command stopped. Retire the session only if the listener is gone.
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                    probe.settimeout(1)
                    try:
                        probe.connect(row['socket'])
                    except (FileNotFoundError, ConnectionRefusedError):
                        self.retire_socket(row)
                    except OSError:
                        pass
                raise SessionError('EXECUTION_STATE_UNKNOWN', '连接在执行期间中断，请查看终端记录核对执行结果。', 409) from None
        if 'error' in answer:
            raise SessionError(**answer['error'])
        return dict(answer['data'], session_id=row['id'])

    def output(self, row, offset, wait=0):
        deadline = time.monotonic() + wait
        with self.log_path(row['id']).open('rb') as log:
            while True:
                row = self.get(row['tool'], row['id'])
                size = os.fstat(log.fileno()).st_size
                if offset > size:
                    raise SessionError('INVALID_OFFSET', '读取位置超过终端记录末尾。', 400)
                if size > offset or row['state'] == 'closed' or time.monotonic() >= deadline:
                    break
                time.sleep(0.06)
            log.seek(offset)
            data = log.read(CHUNK)
        end = offset + len(data)
        return {'data': base64.b64encode(data).decode('ascii'), 'offset': end, 'more': end < size,
                'state': row['state'], 'cols': row['cols'], 'rows': row['rows']}


def agent_request(tool, cli, alias, action, payload, options=None):
    owner = agent_id()
    if not owner:
        raise SessionError('AGENT_ID_REQUIRED', '请为当前 agent 设置 BINDKIT_AGENT_ID。')
    registry = Registry()
    row = registry.session(tool, cli, alias, 'agent', _digest(owner), options or {})
    return registry.request(row, action, payload)


def close_agent(tool, alias):
    if not agent_id():
        raise SessionError('AGENT_ID_REQUIRED', '请为当前 agent 设置 BINDKIT_AGENT_ID。')
    registry = Registry()
    with closing(registry.connect()) as db:
        rows = db.execute("""SELECT * FROM sessions WHERE tool=? AND alias=? AND
            mode='agent' AND owner=? AND state!='closed'""", (tool, alias, _digest(agent_id()))).fetchall()
    for row in rows:
        try:
            registry.request(row, 'close', {})
        except SessionError as exc:
            if exc.code != 'TERMINAL_CLOSED':
                raise
    return len(rows)


def _integer(value, minimum, maximum):
    if isinstance(value, str) and re.fullmatch(r'[0-9]{1,19}', value):
        value = int(value)
    if type(value) is not int or not minimum <= value <= maximum:
        raise SessionError('INVALID_REQUEST', '数值参数超出范围。')
    return value


def _web_session_options(app, login, alias):
    options = {'web_epoch': app.secret.session_epoch(), 'web_expires_at': login.expires_at}
    if 'terminal_target' in app.handlers:
        # A project can resolve the same database alias to another file, server or account.
        # Store a keyed proof in the session options so the client credentials stay private.
        key = hmac.new(app.secret.session_secret(), b'bindkit-web-db:' + login.nonce.encode(),
                       hashlib.sha256).hexdigest()
        resource = app.call_handler('terminal_target', alias, key)
        options['db_target'] = resource['proof']
    else:
        resource = app.call_handler('get', alias)
    if not resource.get('usable'):
        raise SessionError('CONNECTION_UNAVAILABLE', '请先验证并启用连接。', 409)
    return options


def web_dispatch(app, login, method, parts, body, query):
    registry = Registry(app.runtime_dir)
    owner = _digest(login.nonce)
    if not parts:
        if method == 'GET':
            return {'sessions': registry.list(app.tool, owner)}
        if method != 'POST':
            raise SessionError('METHOD_NOT_ALLOWED', '请求方式不支持。', 405)
        if set(body) != {'alias'} or not isinstance(body['alias'], str):
            raise SessionError('INVALID_REQUEST', '请选择已有连接。')
        alias = body['alias']
        options = _web_session_options(app, login, alias)
        cli = app.handlers.get('terminal_cli')
        if not cli:
            raise SessionError('UNSUPPORTED', '请更新终端程序。', 503)
        row = registry.session(app.tool, cli, alias, 'web', owner, options)
        registry.request(row, 'open', {}, web_nonce=login.nonce)
        return registry.public(registry.get(app.tool, row['id']), owner)
    if len(parts) != 2:
        raise SessionError('NOT_FOUND', '终端接口不存在。', 404)
    sid, action = parts
    row = registry.get(app.tool, sid)
    if action == 'output' and method == 'GET':
        offset = _integer(query.get('offset', ['0'])[0], 0, 2**63-1)
        wait = _integer(query.get('wait', ['0'])[0], 0, 1)
        return registry.output(row, offset, wait)
    if method != 'POST':
        raise SessionError('METHOD_NOT_ALLOWED', '请求方式不支持。', 405)
    if row['mode'] != 'web' or row['owner'] != owner:
        raise SessionError('READ_ONLY', '这个终端仅供当前页面旁观。', 403)
    if row['state'] != 'open' and action != 'close':
        raise SessionError('TERMINAL_NOT_OPEN', '请先打开已获授权的终端。', 409)
    if action == 'input' and app.tool == 'ssh' and set(body) == {'data'}:
        try:
            if not isinstance(body['data'], str) or len(base64.b64decode(body['data'], validate=True)) > CHUNK:
                raise ValueError()
        except (ValueError, binascii.Error):
            raise SessionError('INVALID_REQUEST', '终端输入格式或大小无效。') from None
    elif action == 'resize' and app.tool == 'ssh' and set(body) == {'cols', 'rows'}:
        body = {'cols': _integer(body['cols'], 2, 500), 'rows': _integer(body['rows'], 2, 300)}
    elif action == 'query' and app.tool == 'db' and set(body) <= {'sql', 'write', 'unsafe'}:
        if not isinstance(body.get('sql'), str) or not body['sql'].strip() or any(
                type(body[key]) is not bool for key in ('write', 'unsafe') if key in body):
            raise SessionError('INVALID_REQUEST', '请填写 SQL 并确认执行权限。')
        if 'terminal_target' in app.handlers:
            options = _web_session_options(app, login, row['alias'])
            if row['scope'] != registry.scope(options):
                raise SessionError('CONNECTION_CHANGED', '当前数据库连接已改变。请从数据库列表重新打开 SQL 编辑器。', 409)
    elif action != 'close' or body:
        raise SessionError('INVALID_REQUEST', '不支持的终端操作。')
    return registry.request(row, action, body, web_nonce=login.nonce)


def _worker(cli, fd, sid, tool, alias, mode, options):
    # CLI adapters import this module by name. Share SessionError's identity
    # with them even when the worker was started with this file as __main__.
    sys.modules['bindkit_sessions'] = sys.modules[__name__]
    listener = socket.socket(fileno=int(fd))
    path = Path(listener.getsockname())
    registry = Registry()
    options = dict(json.loads(options), session_id=sid)
    terminal = None
    recorder = None
    try:
        loader = importlib.machinery.SourceFileLoader('bindkit_terminal_cli', cli)
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        loader.exec_module(module)
        recorder = _Recorder(registry.log_path(sid))
        listener.settimeout(1)
        db = registry.connect()
        owner = registry.get(tool, sid)['owner']
        try:
            while True:
                if mode == 'web':
                    from bindkit_console import SecretStore
                    if (time.time() >= options['web_expires_at'] or
                            SecretStore(str(registry.runtime / 'secret.json')).session_epoch() != options['web_epoch']):
                        break
                if terminal is not None:
                    if getattr(terminal, 'closed', False):
                        break
                    check = getattr(terminal, 'check_alive', None)
                    if check and check() is False:
                        break
                try:
                    client, _ = listener.accept()
                except socket.timeout:
                    continue
                with client:
                    client.settimeout(10)
                    stop = False
                    try:
                        message = _receive(client)
                    except (EOFError, ValueError, OSError):
                        continue  # Client left before its request was dispatched.
                    try:
                        action, payload = message['action'], message['payload']
                        if mode == 'web':
                            nonce = message.get('web_nonce')
                            if not isinstance(nonce, str) or not hmac.compare_digest(_digest(nonce), owner):
                                raise SessionError('READ_ONLY', '手动终端只接受创建它的网页登录会话输入。', 403)
                        if action == 'close':
                            if terminal:
                                terminal.close()
                                terminal = None
                            recorder.close()
                            recorder = None
                            result = {}
                            stop = True
                        else:
                            if terminal is None:
                                terminal = module.open_terminal(alias, mode, options, recorder.write)
                            result = terminal.handle(action, payload)
                        state = 'closed' if stop else 'open'
                        db.execute('UPDATE sessions SET state=?,updated_at=? WHERE id=?', (state, time.time(), sid))
                        if action == 'resize':
                            db.execute('UPDATE sessions SET cols=?,rows=? WHERE id=?', (payload['cols'], payload['rows'], sid))
                        answer = {'data': result or {}}
                    except SessionError as exc:
                        answer = {'error': {'code': exc.code, 'message': exc.message,
                                            'status': exc.status, 'details': exc.details}}
                    except (Exception, SystemExit):
                        answer = {'error': {'code': 'EXECUTION_STATE_UNKNOWN', 'status': 500,
                            'message': '无法确认终端执行结果，请查看会话记录。'}}
                        stop = True
                    try:
                        _send(client, answer)
                    except SessionError as exc:
                        _send(client, {'error': {'code': exc.code, 'message': exc.message, 'status': exc.status}})
                    except OSError:
                        # The request was dispatched once, even if its client left.
                        pass
                    if stop:
                        break
        finally:
            db.close()
    finally:
        try:
            if terminal is not None:
                terminal.close()
        finally:
            if recorder is not None:
                recorder.close()
            listener.close()
            registry.retire_socket({'id': sid, 'socket': str(path)})


class _Recorder:
    """Store the visible byte stream; the adapter never passes keyboard input."""
    _begin = re.compile(br'-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----')
    _prefix = b'-----BEGIN '

    def __init__(self, path):
        self.file = path.open('ab', buffering=0)
        self.pending = b''
        self.footer = None
        self.lock = threading.Lock()

    def write(self, data):
        if isinstance(data, str):
            data = data.encode('utf-8', 'replace')
        with self.lock:
            data = self.pending + data
            self.pending = b''
            while data:
                if self.footer:
                    end = data.find(self.footer)
                    if end < 0:
                        self.pending = data[-(len(self.footer) - 1):]
                        return
                    data = data[end + len(self.footer):]
                    self.footer = None
                    continue
                begin = self._begin.search(data)
                if begin:
                    self.file.write(data[:begin.start()] + b'[REDACTED]')
                    self.footer = b'-----END ' + begin.group(1) + b'-----'
                    data = data[begin.end():]
                    continue
                # A header or even its initial dashes may straddle two PTY reads.
                last = data.rfind(self._prefix)
                if last >= 0 and re.fullmatch(br'[A-Z0-9 -]{0,60}', data[last + len(self._prefix):]):
                    keep = len(data) - last
                else:
                    keep = 0
                    for size in range(min(len(data), len(self._prefix) - 1), 0, -1):
                        if data.endswith(self._prefix[:size]):
                            keep = size
                            break
                self.file.write(data[:-keep] if keep else data)
                self.pending = data[-keep:] if keep else b''
                return

    def close(self):
        with self.lock:
            if not self.footer:
                self.file.write(self.pending)
            self.file.close()


if __name__ == '__main__':
    _worker(*sys.argv[1:])
