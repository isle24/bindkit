"""A database connection owned by one session worker. Input is SQL, never a client prompt."""
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import selectors
import shlex
import sqlite3
import subprocess
import time
from contextlib import closing
from urllib.parse import quote

from bindkit_orchestration import connection_context
from bindkit_policy import SENSITIVE_SQL_COLUMN
from bindkit_sessions import SessionError


_CONTEXT = re.compile(r'\b(?:SET_CONFIG|ATTACH|DETACH|LOAD_EXTENSION|READFILE|WRITEFILE)\b|'
                      r'\bVACUUM\s+(?:\w+\s+)?INTO\b', re.I)
_CLIENT_WORDS = re.compile(r'(?im)^\s*(?:charset|delimiter|source|system|connect|tee|pager|'
                           r'edit|quit|exit|rehash|help|use)\b')
_TRANSACTION = re.compile(
    r'(?:BEGIN(?:\s+(?:WORK|TRANSACTION|DEFERRED|IMMEDIATE|EXCLUSIVE))?|'
    r'START\s+TRANSACTION(?:\s+READ\s+(?:ONLY|WRITE))?|'
    r'COMMIT(?:\s+(?:WORK|TRANSACTION))?|ROLLBACK(?:\s+(?:WORK|TRANSACTION))?|'
    r'(?:SAVEPOINT|RELEASE(?:\s+SAVEPOINT)?|ROLLBACK\s+TO(?:\s+SAVEPOINT)?)\s+[A-Za-z_]\w*)',
    re.I | re.ASCII)


def connection_proof(rec, challenge):
    """Match each caller's expanded config without a password or stable secret hash in IPC."""
    fields = ('name', 'engine', 'host', 'port', 'user', 'password', 'file', 'database', 'via',
              'via_ssh', 'docker_exec', 'client_path', 'config_file', 'read_only')
    encoded = json.dumps([rec.get(k) for k in fields], ensure_ascii=False).encode()
    return hmac.new(bytes.fromhex(challenge), encoded, hashlib.sha256).hexdigest()


def _visible_value(db, value):
    if isinstance(value, str):
        return db.redact(value)
    if isinstance(value, dict):
        return {k: '***' if SENSITIVE_SQL_COLUMN.search(k) else _visible_value(db, v) for k, v in value.items()}
    if isinstance(value, list):
        return [_visible_value(db, v) for v in value]
    return value


def statement(db, sql, engine):
    db.check_client_metacommands(sql, engine)
    if not sql.strip() or '\x00' in sql:
        db.die('USAGE', '请提交一条完整的 SQL。')
    if engine == 'mysql' and _CLIENT_WORDS.search(sql):
        db.die('UNSUPPORTED', '连续会话固定连接目标，客户端命令已禁用。')
    if engine == 'sqlite' and any(line.lstrip().startswith('.') or line.strip().lower() in ('go', '/')
                                  for line in sql.splitlines()):
        db.die('UNSUPPORTED', 'SQLite 客户端命令和批次分隔符已禁用。')
    if db.count_statements(sql, engine) != 1:
        db.die('USAGE', '连续会话每次提交一条 SQL，以便逐条授权、执行和重试。')
    body = db.strip_sql_tail(sql, engine)
    if engine in ('postgres', 'sqlite') and ';' in body:
        # These native clients accept batches. Only an unambiguous quoted
        # value may contain an embedded semicolon in a live request.
        quoted = re.sub(r"'(?:''|[^'])*'" + r'|"(?:""|[^"])*"', '', body)
        if ';' in quoted or any(x in body for x in ('\\', '$', '--', '/*')):
            db.die('USAGE', '连续会话每次提交一条 SQL。')
    kw = db.first_keyword(body, engine)
    if kw in ('BEGIN', 'START', 'COMMIT', 'ROLLBACK', 'SAVEPOINT', 'RELEASE', 'ABORT', 'END') and not _TRANSACTION.fullmatch(body):
        db.die('UNSUPPORTED', '请使用明确的 BEGIN、COMMIT、ROLLBACK 或保存点语句控制当前事务。')
    clean = db.flatten_sql(body)
    if engine == 'mysql' and re.search(r'/\*(?:!|M!)', body, re.I):
        db.die('UNSUPPORTED', '连续会话中请将可执行注释写成普通 SQL。')
    # The selected database, search path, authorization, lexer and read-only guard
    # belong to the connection owner. MySQL user variables do not change them.
    if (kw in ('USE', 'RESET', 'DISCARD', 'EXECUTE', 'PREPARE', 'CALL', 'DO', 'COPY', 'LOAD')
            or (kw == 'SET' and not (engine == 'mysql' and re.fullmatch(
                r'\s*SET\s+@[A-Za-z_]\w*\s*(?::=|=)\s*(?:NULL|-?\d+(?:\.\d+)?|'
                r"'(?:''|[^'\\])*')\s*", body, re.I)))
            or _CONTEXT.search(clean)
            or (kw == 'PRAGMA' and re.search(r'\b(?:query_only|writable_schema|trusted_schema)\b', clean, re.I)
                and not re.fullmatch(r'\s*PRAGMA\s+(?:main\.)?(?:query_only|writable_schema|trusted_schema)', body, re.I))):
        db.die('UNSUPPORTED', '这条语句会改变会话的授权或执行环境。请使用固定数据库和普通 SQL。')
    return body, kw


class DatabaseTerminal:
    def __init__(self, db, alias, mode, options, emit):
        self.db, self.alias, self.mode, self.options, self.emit = db, alias, mode, options, emit
        self.client = None
        self.closed = False
        self.identity = None
        self.database = None
        self.protection = None

    def load(self, need_policy=False):
        try:
            db = self.db
            cfg = db.load_effective_config(explicit=self.options.get('config'))
            rec = db.require_usable(db.get_entry(cfg, self.alias))
            if self.options.get('database'):
                rec = dict(rec, database=self.options['database'])
            identity = (connection_context(rec, 'db'), rec.get('password'), rec.get('client_path'))
            if self.identity is not None and self.identity != identity:
                db.die('CONNECTION_CHANGED', '数据库连接或凭据已改变，原会话已关闭。请重新执行。')
            policy, scope = None, None
            in_tx = self.client is not None and self.client.transaction
            if need_policy or in_tx:
                policy = db.load_policy_module(required=True)
                pol = policy.read_policy('db')
                if pol['corrupt']:
                    db.die('STATE_CORRUPT', '数据库策略文件损坏。')
                if pol['exists']:
                    scope = policy.effective_db_policy(pol['data'], self.alias)
                if in_tx and self.protection != (rec['read_only'], scope):
                    db.die('AUTHZ_DENIED', '连接权限或策略已改变，未提交的事务已回滚，会话已关闭。')
            self.identity = identity
            return cfg, rec, policy, scope
        except (self.db.DbbindError, OSError, ValueError):
            self.close()
            raise

    def connect(self, rec, timeout):
        if self.client is not None:
            return
        if rec['engine'] == 'sqlite':
            if self.options.get('database') not in (None, '', 'main'):
                self.db.die('USAGE', 'SQLite 会话使用别名配置的 main 数据库。')
            self.database = 'main'
        if rec['engine'] == 'sqlite' and rec['via'] == 'local':
            self.client = LocalSQLite(self.db, rec)
        else:
            try:
                self.client = NativeClient(self.db, rec, timeout)
            except (self.db.DbbindError, OSError):
                self.closed = True
                raise
            if rec['engine'] != 'sqlite':
                sql = ('SELECT JSON_ARRAY(DATABASE())' if rec['engine'] == 'mysql'
                       else 'SELECT pg_catalog.json_build_array(pg_catalog.current_database())')
                _, rows, _ = self.client.raw(sql, timeout, trusted=True)
                if len(rows) != 1 or len(rows[0]) != 1:
                    self.close()
                    self.db.die('CONNECT_FAILED', '无法确认客户端的实际默认数据库。')
                self.database = json.loads(rows[0][0])[0]
            else:
                self.client.raw('SELECT 1', timeout, trusted=True)

    def output(self, value):
        value = self.db.redact(value)
        # Escape terminal-control bytes present in results (including OSC/clipboard).
        value = re.sub(r'[\x00-\x08\x0b-\x1f\x7f-\x9f]', lambda m: '\\x%02x' % ord(m.group()), value)
        self.emit(value.replace('\n', '\r\n') + '\r\n')

    def handle(self, action, payload):
        db = self.db
        try:
            cfg, rec, policy, scope = self.load(need_policy=action == 'query')
            operator = policy and policy.operator_owner()
            requester = 'web' if self.mode == 'web' or operator else 'ai'
            checking_browser = operator or action == 'check_operator_target'
            if self.mode == 'agent' and (checking_browser or payload.get('challenge')):
                challenge, proof = payload.get('challenge'), payload.get('connection_proof')
                # SQLite always opens main on the alias's file. The browser proves its
                # configured record, even when the CLI explicitly spelled --database main.
                bound = rec
                if checking_browser and rec['engine'] == 'sqlite' and self.options.get('database') == 'main':
                    bound = cfg['entries'][self.alias]
                if (not isinstance(challenge, str) or not re.fullmatch(r'(?:[0-9a-f]{32}){1,2}', challenge)
                        or not isinstance(proof, str) or not re.fullmatch(r'[0-9a-f]{64}', proof)
                        or not hmac.compare_digest(proof, connection_proof(bound, challenge))):
                    if not checking_browser:
                        self.close()
                    db.die('CONNECTION_CHANGED', '当前调用方与原会话的数据库配置不同，请重新核对连接。')
            if action == 'check_operator_target':
                return {}
            if action == 'open':
                self.connect(rec, db.DEFAULT_TIMEOUT)
                return {}
            if action != 'query':
                db.die('USAGE', '数据库终端只接受 SQL 查询。')
            sql = payload['sql']
            visible = policy.redact_sql(sql)
            flag = ' --unsafe' if payload.get('unsafe') else ' --write' if payload.get('write') else ''
            self.output('sql%s> %s' % (flag, visible))
            body, kw = statement(db, sql, rec['engine'])
            unsafe = payload.get('unsafe') is True
            write = payload.get('write') is True or unsafe
            limit = payload.get('limit', db.resolve_limit(cfg, None))
            timeout = payload.get('timeout', db.DEFAULT_TIMEOUT)
            if (limit is not None and (type(limit) is not int or limit < 0)) or type(timeout) is not int or timeout <= 0:
                db.die('USAGE', 'limit 必须是非负整数，timeout 必须是正整数。')
            # Reject known out-of-scope targets before establishing a network connection.
            # The browser's explicit read/DML/DDL selection is a ceiling for this submission.
            guarded = dict(rec, read_only=True) if requester == 'web' else rec
            if self.client is None:
                db.guard_sql(guarded, sql, write_ok=write, unsafe=unsafe)
                if scope:
                    default = 'main' if rec['engine'] == 'sqlite' else rec.get('database')
                    required = policy.sql_required_level(sql, rec['engine'])
                    if policy.LEVEL_RANK[required] > policy.LEVEL_RANK[scope['max_level']]:
                        gate = policy.gate_db(self.alias, sql, rec['engine'], default, write, unsafe,
                                              requester=requester)
                        raise db._raise_gate(gate)
                    allowed, reason, hint, _ = policy._check_db_whitelist(
                        self.alias, sql, rec['engine'], default, scope, required)
                    if not allowed:
                        policy.audit('db', requester, self.alias, 'exec', 'deny', target=sql, note=reason)
                        db.die('AUTHZ_DENIED', reason, hint)
            self.connect(rec, timeout)
            effective = dict(guarded, database=self.database)
            self.protection = (rec['read_only'], scope)
            def refresh():
                _, current, _, _ = self.load()
                return dict(current, database=self.database)
            warnings = db.authorize_exec(effective, sql, write, unsafe, refresh,
                session_id=self.options['session_id'], requester=requester)
            read_only = (guarded['read_only'] and not write) or bool(scope and scope['max_level'] == 'read')
            before = time.monotonic()
            columns, rows, affected = self.client.query(body, kw, limit, timeout, read_only, scope)
            seen = len(rows)
            truncated = limit is not None and seen > limit
            if truncated:
                rows = rows[:limit]
                seen = limit + 1
            result = db.exec_envelope(effective, sql, limit, {
                'columns': columns, 'rows': rows, 'affected_rows': affected, 'row_count': seen,
                'row_count_exact': not truncated, 'returned': len(rows), 'truncated': truncated,
                'duration_ms': int((time.monotonic() - before) * 1000), 'warnings': []}, warnings)
            if columns and not payload.get('file_only'):
                self.output('\t'.join(db.redact(c) for c in columns))
                secret_columns = [SENSITIVE_SQL_COLUMN.search(str(c)) is not None for c in columns]
                for i in range(0, len(rows), 128):
                    lines = []
                    for row in rows[i:i + 128]:
                        cells = ['***' if secret else _visible_value(db, value)
                                 for secret, value in zip(secret_columns, row)]
                        lines.append(json.dumps(cells, ensure_ascii=False))
                    self.output('\n'.join(lines))
            if payload.get('file_only'):
                self.output('已向 CLI 返回 %d 行供导出。' % len(rows))
            self.output('返回 %d 行%s' % (len(rows), '（已截断）' if truncated else '')
                        if affected is None else '影响 %d 行' % affected)
            if self.mode == 'agent' and payload.get('result_file'):
                with open(payload['result_file'], 'x', encoding='utf-8') as stream:
                    json.dump(result, stream, ensure_ascii=False)
                return {}
            return result
        except db.DbbindError as exc:
            err = db.error_payload(exc.code, exc.message, exc.hint, exc.extra)['error']
            self.output('%s  %s' % (err['code'], err['message']))
            status = {'NOT_FOUND': 404, 'AUTHZ_DENIED': 403, 'READONLY_BLOCKED': 403, 'DDL_BLOCKED': 403,
                      'APPROVAL_REQUIRED': 409, 'CONNECTION_CHANGED': 409, 'TIMEOUT': 504}.get(exc.code, 400)
            details = dict(exc.extra, exit_code=exc.exit_code)
            if exc.hint:
                details['hint'] = db.redact(exc.hint)
            raise SessionError(exc.code, err['message'], status, details) from None
        except (OSError, sqlite3.Error) as exc:
            self.output('SQL_ERROR  ' + str(exc))
            raise SessionError('SQL_ERROR', db.redact(str(exc)), 400, {'exit_code': 1}) from None

    def check_alive(self):
        if self.closed or (self.client is not None and not self.client.alive()):
            return False
        if self.identity is not None:
            try:
                self.load()
            except self.db.DbbindError as exc:
                self.output('%s  %s' % (exc.code, exc.message))
                return False
            except (OSError, ValueError):
                self.output('无法核对连接配置，数据库会话已关闭。')
                return False
        return True

    def close(self):
        self.closed = True
        if self.client is not None:
            client, self.client = self.client, None
            client.close()


class LocalSQLite:
    def __init__(self, db, rec):
        self.db = db
        self.conn = sqlite3.connect('file:' + quote(rec['file']) + '?mode=rw', uri=True,
                                    isolation_level=None, cached_statements=0)

    def alive(self):
        return True

    @property
    def transaction(self):
        return self.conn.in_transaction

    def close(self):
        self.conn.close()

    def query(self, sql, kw, limit, timeout, read_only, scope):
        self.conn.execute('PRAGMA query_only=' + ('ON' if read_only else 'OFF'))
        self.conn.execute('PRAGMA busy_timeout=%d' % (timeout * 1000))
        deadline = time.monotonic() + timeout
        self.conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
        denied = []
        if scope:
            def authorize(op, name, arg, database, source):
                # SQLite resolves the real table even through views and trigger bodies.
                target = sqlite_denied(_SQLITE_ACTIONS.get(op), name, arg, database, kw, scope)
                if target:
                    denied.append(target)
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK
            self.conn.set_authorizer(authorize)
        try:
            with closing(self.conn.execute(sql)) as cursor:
                columns = [d[0] for d in (cursor.description or [])]
                data = cursor.fetchall() if limit is None else cursor.fetchmany(limit + 1)
                rows = [[v.decode('utf-8', 'replace') if isinstance(v, bytes) else v for v in row] for row in data]
                # DML RETURNING must finish, even when only the first rows are displayed.
                if columns and cursor.rowcount == 0 and kw in ('UPDATE', 'INSERT', 'DELETE', 'REPLACE'):
                    for _ in cursor:
                        pass
                affected = cursor.rowcount if cursor.rowcount >= 0 else None
                return columns, rows, affected
        except sqlite3.Error as exc:
            if denied:
                self.db.die('AUTHZ_DENIED', '实际访问的对象不在白名单内：%s' % denied[0])
            if time.monotonic() >= deadline:
                self.db.die('TIMEOUT', 'SQL 执行超时。')
            self.db.die('SQL_ERROR', str(exc), self.db._ERROR_HINTS['SQL_ERROR'])
        finally:
            # Python 3.9 treats None as a callback and denies all subsequent SQL.
            if scope:
                self.conn.set_authorizer(lambda *_: sqlite3.SQLITE_OK)
            self.conn.set_progress_handler(None, 0)


_SQLITE_ACCESS = ('READ', 'INSERT', 'UPDATE', 'DELETE', 'CREATE_TABLE', 'CREATE_TEMP_TABLE',
    'DROP_TABLE', 'DROP_TEMP_TABLE', 'CREATE_VIEW', 'CREATE_TEMP_VIEW', 'DROP_VIEW', 'DROP_TEMP_VIEW')
_SQLITE_SECOND_ARG = ('CREATE_INDEX', 'CREATE_TEMP_INDEX', 'DROP_INDEX', 'DROP_TEMP_INDEX',
    'CREATE_TRIGGER', 'CREATE_TEMP_TRIGGER', 'DROP_TRIGGER', 'DROP_TEMP_TRIGGER', 'ALTER_TABLE')
_SQLITE_ACTIONS = {getattr(sqlite3, 'SQLITE_' + op): op for op in (*_SQLITE_ACCESS, *_SQLITE_SECOND_ARG, 'PRAGMA')}


def sqlite_denied(op, name, arg, database, keyword, scope):
    if op in _SQLITE_ACCESS:
        table = name
    elif op in _SQLITE_SECOND_ARG:
        table = arg
    elif op == 'PRAGMA' and name in ('table_info', 'table_xinfo', 'index_list', 'foreign_key_list'):
        table = arg
    else:
        return None
    if table in ('sqlite_master', 'sqlite_temp_master') and keyword in ('CREATE', 'ALTER', 'DROP'):
        return None
    for value, allowed in ((database, scope['allowed_databases']), (table, scope['allowed_tables'])):
        if value and allowed is not None and value.lower() not in {str(s).lower() for s in allowed}:
            return value
    return None


class NativeClient:
    """One native client on the configured local, SSH or docker transport."""
    def __init__(self, db, rec, timeout):
        self.db, self.engine, self.rec = db, rec['engine'], rec
        database = rec.get('database') or ''
        if database.startswith('-') or (self.engine == 'postgres' and ('=' in database or '://' in database)):
            db.die('USAGE', '请使用数据库名，不能用客户端参数或连接串选择目标。')
        eng = db.engine_of(rec)
        args, _, _ = eng.plan(rec, 'SELECT 1', 'query', allow_write=True)
        self.null = 'bindkit_null_' + secrets.token_hex(16)
        self.prepared = 'bindkit_sql_' + secrets.token_hex(12)
        if self.engine == 'postgres':
            args = [a for a in args if a not in ('-t', '-A', '--csv', 'ON_ERROR_STOP=1', '-v')]
            args += ['-q', '--csv', '-P', 'pager=off', '-P', 'footer=off', '-P', 'null=' + self.null,
                     '-v', 'VERBOSITY=terse', '-v', 'ON_ERROR_STOP=0']
        elif self.engine == 'mysql':
            args = ['--force', '--unbuffered', '--binary-mode', '--skip-reconnect', '--column-type-info'] + args
        else:
            args = ['-batch', '-init', '/dev/null', '-json', rec['file']]
        argv, env, prelude = db.build_invocation(rec, args, '', allow_write=True)
        self.proc = subprocess.Popen(argv, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, bufsize=0)
        os.set_blocking(self.proc.stdin.fileno(), False)
        os.set_blocking(self.proc.stdout.fileno(), False)
        self.prelude = prelude
        self.ready = False
        self.read_only = None
        self.transaction = False
        try:
            # Discard SSH login banners before interpreting database output.
            self.exchange('SELECT 1;\n', timeout)
        except BaseException:
            self.close()
            raise

    def alive(self):
        return self.proc.poll() is None

    def close(self):
        self.proc.stdin.close()
        if self.proc.poll() is None:
            self.proc.terminate()
        try:
            self.proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.proc.stdout.close()

    def exchange(self, script, timeout):
        marker = 'bk_' + secrets.token_hex(16)
        if self.engine == 'postgres':
            end = r'\echo ' + marker + ' :ERROR :ROW_COUNT\n'
            frame = re.compile(rb'(?m)^' + marker.encode() + rb' (true|false) ([0-9]+)\r?\n')
        elif self.engine == 'mysql':
            end = "SELECT '%s' AS %s;\n" % (marker, marker)
            frame = re.compile(rb'(?m)^' + marker.encode() + b'\n' + marker.encode() + b'\n')
        else:
            end = '.print ' + marker + '\n'
            frame = re.compile(rb'(?m)^' + marker.encode() + b'\r?\n')
        data = bytearray()
        pending = memoryview((self.prelude + script + end).encode())
        self.prelude = ''
        deadline = time.monotonic() + timeout
        try:
            with selectors.DefaultSelector() as poll:
                poll.register(self.proc.stdin, selectors.EVENT_WRITE)
                poll.register(self.proc.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        self.close()
                        self.db.die('TIMEOUT', 'SQL 客户端响应超时，会话已关闭。请核对本次执行结果。')
                    for key, _ in poll.select(remaining):
                        if key.fileobj is self.proc.stdin:
                            n = os.write(key.fd, pending[:65536])
                            pending = pending[n:]
                            if not pending:
                                poll.unregister(key.fileobj)
                            continue
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            message = self.db.first_line(data.decode('utf-8', 'replace'))
                            self.close()
                            if self.ready:
                                self.db.die('EXECUTION_STATE_UNKNOWN', '数据库连接已断开，请核对执行结果。')
                            code, message = self.db.classify_db_error(message)
                            self.db.die(code, message)
                        old = len(data)
                        data.extend(chunk)
                        match = frame.search(data, max(0, old - 128))
                        if match:
                            self.ready = True
                            output = data[:match.start()].decode('utf-8', 'replace')
                            if self.engine == 'postgres':
                                if match[1] == b'true':
                                    self.db.die('SQL_ERROR', self.db.first_line(output))
                                return output, int(match[2])
                            err = re.search(r'(?im)^(?:ERROR\s+[0-9]+\b|(?:Parse|Runtime) error\b|Error:).*', output)
                            if err:
                                self.db.die('SQL_ERROR', self.db.first_line(err.group()))
                            return output, None
        except (BrokenPipeError, ConnectionError):
            self.close()
            self.db.die('EXECUTION_STATE_UNKNOWN', '会话连接中断，请核对执行结果。')

    def raw(self, sql, timeout, trusted=False, affected=False):
        db = self.db
        if self.engine == 'postgres':
            # Only trusted ASCII and a hex-encoded SQL value reach psql's command parser.
            # Direct rollback must also work when the transaction has failed.
            if trusted or _TRANSACTION.fullmatch(sql):
                script = sql + ';\n'
            else:
                script = "SELECT pg_catalog.convert_from(pg_catalog.decode('%s','hex'),'UTF8')\n\\gexec\n" % sql.encode().hex()
            if affected:
                script = '\\set QUIET off\n' + script + '\\set QUIET on\n'
            output, _ = self.exchange(script, timeout)
            count = None
            if affected:
                # ROW_COUNT is the number of queries generated by gexec.
                # The final command tag reports the actual affected row count.
                tag = re.search(r'(?m)^(?:INSERT \d+|UPDATE|DELETE|MERGE) (\d+)\n?\Z', output)
                if tag:
                    count = int(tag[1])
                    output = output[:tag.start()]
            rows = list(csv.reader(io.StringIO(output)))
            if not rows:
                return [], [], count if affected else None
            return rows[0], [[None if s == self.null else db.infer_scalar(s) for s in row] for row in rows[1:]], count if affected else None
        if self.engine == 'mysql':
            if trusted or _TRANSACTION.fullmatch(sql):
                script = sql
            else:
                # PREPARE also enforces one server statement and prevents the client from
                # interpreting SQL text as source/system/delimiter or a backslash command.
                setup = "SET @%s=CONVERT(X'%s' USING utf8mb4);\nPREPARE %s FROM @%s;\n" % (
                    self.prepared, sql.encode().hex(), self.prepared, self.prepared)
                self.exchange(setup, timeout)
                script = 'EXECUTE ' + self.prepared
            script += ';\n'
            if affected:
                script += 'SELECT ROW_COUNT() AS dbbind_affected_rows;\n'
            output, _ = self.exchange(script, timeout)
            columns, rows, count, _ = db.mysql_parse(output, 'tsv-sentinel' if affected else 'tsv')
            return columns, rows, count
        script = sql + ';\n'
        if affected:
            script += 'SELECT changes() AS dbbind_affected_rows;\n'
        output, _ = self.exchange(script, timeout)
        columns, rows, count, _ = db.sqlite_parse(output, 'json-sentinel' if affected else 'json-lines')
        return columns, rows, count

    def query(self, sql, kw, limit, timeout, read_only, scope):
        db, engine = self.db, self.engine
        if self.transaction and engine != 'sqlite' and read_only and not self.read_only:
            db.die('READONLY_BLOCKED', '当前事务已获写权限，无法切为只读。请以已授权级别执行或结束事务。')
        if not self.transaction or engine == 'sqlite':
            toggle = ('READ ONLY' if read_only else 'READ WRITE')
            if engine == 'postgres':
                setup = 'SET SESSION CHARACTERISTICS AS TRANSACTION ' + toggle
            elif engine == 'mysql':
                setup = 'SET SESSION TRANSACTION ' + toggle
            else:
                setup = 'PRAGMA query_only=' + ('ON' if read_only else 'OFF')
            self.raw(setup, timeout, trusted=True)
            self.read_only = read_only
        if engine == 'postgres' and scope:
            import bindkit_policy as policy
            refs = policy.sql_targets(sql, engine)['refs']
            names = {case for prefix, name in refs if not prefix for case in (name, name.lower())}
            if names:
                # Resolve unqualified references on this backend, with its real search_path.
                values = ','.join("(pg_catalog.convert_from(pg_catalog.decode('%s','hex'),'UTF8'))" %
                                  name.encode().hex() for name in sorted(names))
                check = ("SELECT COALESCE(n.nspname,pg_catalog.current_schema()) FROM (VALUES " + values +
                         ") AS t(name) LEFT JOIN pg_catalog.pg_class c ON c.oid=pg_catalog.to_regclass("
                         "pg_catalog.quote_ident(t.name)) LEFT JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace")
                _, namespaces, _ = self.raw(check, timeout)
                schemas = scope['allowed_schemas']
                allowed = None if schemas is None else {s.lower() for s in schemas}
                read = policy.sql_required_level(sql, engine) == 'read'
                for (name,) in namespaces:
                    namespace = str(name or '').lower()
                    if namespace in policy.METADATA_FORBIDDEN:
                        db.die('AUTHZ_DENIED', '禁止访问实际目标系统模式：%s' % namespace)
                    if namespace in policy.METADATA_READ_OK:
                        if not scope['allow_metadata']:
                            db.die('AUTHZ_DENIED', '该别名禁止读取元数据模式：%s' % namespace)
                        if read:
                            continue
                    if allowed is not None and namespace not in allowed:
                        db.die('AUTHZ_DENIED', '实际目标 schema 不在白名单内：%s' % namespace)
        dml = kw in db.DML_KEYWORDS or (kw == 'WITH' and bool(set(db.write_hits(sql)) & db.DML_KEYWORDS))
        returns = re.search(r'\bRETURNING\b', sql, re.I)
        affected = dml and (engine == 'postgres' or not returns)
        if engine == 'sqlite' and scope and any(scope[k] is not None for k in ('allowed_tables', 'allowed_databases')):
            # The native sqlite3 shell exposes the same resolved-object authorizer
            # callbacks during EXPLAIN. No user DML runs in this preflight.
            explain = sql if kw == 'EXPLAIN' else 'EXPLAIN ' + sql
            output, _ = self.exchange('.auth on\n' + explain + ';\n.auth off\n', timeout)
            seen = False
            for line in output.splitlines():
                if not line.startswith('authorizer: '):
                    continue
                seen = True
                try:
                    _, op, name, arg, database, _ = shlex.split(line)
                except ValueError:
                    db.die('AUTHZ_DENIED', '无法核对 SQLite 的实际访问对象。')
                denied = sqlite_denied(op, name, None if arg == 'NULL' else arg,
                                       None if database == 'NULL' else database, kw, scope)
                if denied:
                    db.die('AUTHZ_DENIED', '实际访问的对象不在白名单内：%s' % denied)
            if not seen:
                db.die('AUTHZ_DENIED', '远程 sqlite3 未报告授权对象，无法执行白名单查询。')
        # Bound row-producing SELECTs on the server. Keep DML/RETURNING intact.
        suffix = '' if limit is None else ' LIMIT %d' % (limit + 1)
        wrappable = kw in ('SELECT', 'VALUES', 'WITH', 'TABLE') and not db.write_hits(sql)
        if engine == 'postgres' and wrappable:
            wrap = 'SELECT pg_catalog.row_to_json("bindkit row") FROM (\n%s\n) AS "bindkit row"' % sql
            _, packets, _ = self.raw(wrap + suffix, timeout)
            if packets:
                values = [db.json_loads_pairs(row[0]) for row in packets]
                cols, rows = db.pairs_to_columns_rows(values)
                return cols, rows, None
            cols, _, _ = self.raw('SELECT * FROM (\n%s\n) AS t LIMIT 0' % sql, timeout)
            return cols, [], None
        if engine == 'mysql' and wrappable:
            derived = ' FROM (\n%s\n) AS bk' % sql
            cols = []
            try:
                cols, _, _ = self.raw('SELECT *' + derived + ' LIMIT 0', timeout)
            except db.DbbindError as exc:
                if exc.code != 'SQL_ERROR':
                    raise
            if cols:
                refs = ','.join('bk.`%s`' % str(c).replace('`', '``') for c in cols)
                _, packets, _ = self.raw('SELECT JSON_ARRAY(' + refs + ')' + derived + suffix, timeout)
                rows = [json.loads(str(row[0]), parse_float=db.infer_scalar) for row in packets]
                return cols, rows, None
            if limit is not None:
                # A derived table requires distinct names. Bound the original projection
                # on the server so that its duplicate labels and their order survive.
                count = re.search(r'\bLIMIT\s+(?:[0-9]+\s*,\s*)?(?P<count>[0-9]+)'
                                  r'(?:\s+OFFSET\s+[0-9]+)?\s*\Z', sql, re.I)
                if count and not any(comment in sql for comment in ('--', '#', '/*')):
                    start, end = count.span('count')
                    sql = sql[:start] + str(min(int(count['count']), limit + 1)) + sql[end:]
                elif re.search(r'\bLIMIT\b', sql, re.I):
                    sql = '(\n%s\n)%s' % (sql, suffix)
                else:
                    sql += '\n' + suffix
        if engine == 'sqlite' and wrappable and limit is not None:
            sql = 'SELECT * FROM (\n%s\n) AS bindkit_row' % sql + suffix
        cols, rows, count = self.raw(sql, timeout, affected=affected)
        if kw in ('BEGIN', 'START', 'SAVEPOINT'):
            self.transaction = True
        elif kw in ('END', 'COMMIT') or (kw == 'ROLLBACK' and not re.search(r'\bTO\b', sql, re.I)):
            self.transaction = False
        return cols, rows, count
