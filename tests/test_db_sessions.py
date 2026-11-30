"""Real isolated database connections shared across separate dbbind processes."""
import base64
from contextlib import closing
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / 'dbbind/dbbind'
sys.path.insert(0, str(ROOT / 'bindconsole'))
from bindkit_console import SecretStore
from bindkit_sessions import Registry, SessionError, web_dispatch


class DatabaseSessions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.runtime = self.home / 'console'
        self.runtime.mkdir()
        (self.runtime / 'lib').symlink_to(ROOT / 'bindconsole')
        self.env = patch.dict(os.environ, {'HOME': tmp.name, 'BINDCONSOLE_HOME': str(self.runtime),
            'BINDKIT_AGENT_ID': 'fixture-one', 'DBBIND_CONFIG': '', 'PYTHONDONTWRITEBYTECODE': '1'})
        self.env.start()
        self.addCleanup(self.env.stop)
        policy_spec = importlib.util.spec_from_file_location('fixture_db_policy',
            ROOT / 'bindconsole/bindkit_policy.py')
        self.policy = importlib.util.module_from_spec(policy_spec)
        policy_spec.loader.exec_module(self.policy)
        self.assertEqual(Path(self.policy.tool_paths('db')['policy']), self.home / '.dbbind/policy.json')
        self.file = self.home / 'fixture.sqlite'
        with closing(sqlite3.connect(self.file)) as db:
            db.executescript('CREATE TABLE items(id); INSERT INTO items VALUES (1),(2),(3);'
                             'CREATE TABLE private(id); CREATE VIEW public_view AS SELECT id FROM private;')
        self.config = self.home / '.dbbind/config.json'
        self.config.parent.mkdir()
        self.configure({'engine': 'sqlite', 'file': str(self.file)})
        loader = importlib.machinery.SourceFileLoader('fixture_db', str(CLI))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        self.cli = importlib.util.module_from_spec(spec)
        loader.exec_module(self.cli)
        self.registry = Registry()
        self.addCleanup(self.close_sessions)

    def configure(self, entry):
        self.config.write_text(json.dumps({'version': 1, 'defaults': {'limit': 2},
                                           'databases': {'fixture': entry}}))

    def close_sessions(self):
        for row in self.registry.list('db', ''):
            if row['state'] != 'closed':
                record = self.registry.get('db', row['id'])
                if row['mode'] == 'web':
                    self.registry.request(record, 'close', {}, web_nonce='fixture-browser')
                else:
                    self.registry.request(record, 'close', {})

    def invoke(self, *args, rc=0):
        proc = subprocess.run([sys.executable, str(CLI), *args], cwd=self.home, text=True,
                              capture_output=True, timeout=15)
        self.assertEqual(proc.returncode, rc, proc.stdout + proc.stderr)
        return json.loads(proc.stdout)

    def query(self, sql, *args, rc=0):
        return self.invoke('exec', '--json', *args, 'fixture', sql, rc=rc)

    def waiting_query(self, sql, *flags, seconds=8, reason=None):
        proc = subprocess.Popen([sys.executable, str(CLI), 'exec', '--json', '--wait-approval',
                                 str(seconds), *flags, 'fixture', sql], cwd=self.home,
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        def stop():
            if proc.poll() is None:
                proc.kill()
            proc.communicate()
        self.addCleanup(stop)
        self.assertTrue(select.select([proc.stderr], [], [], 6)[0], 'waiting CLI must promptly give the approval link')
        message = proc.stderr.readline()
        if reason:
            self.assertIn(reason, message)
        approval = re.search(r'\bapr_[A-Za-z0-9_]+', message)
        session = re.search(r'/db/#/terminals\?session=([a-f0-9]{32})', message)
        self.assertIsNotNone(approval, message)
        self.assertIsNotNone(session, message)
        self.assertFalse(select.select([proc.stdout], [], [], 0)[0], 'stdout must wait for the final JSON')
        return proc, approval.group(), session.group(1)

    def test_waiters_resume_one_approved_write_in_the_original_sqlite_session(self):
        sid = self.query('CREATE TEMP TABLE input AS SELECT 17 AS id', '--unsafe')['session_id']
        self.policy.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': True}}})
        sql = 'INSERT INTO items SELECT id FROM input'
        first, rid, first_sid = self.waiting_query(sql, '--write', '--timeout', '1')
        other, other_id, other_sid = self.waiting_query(sql, '--write', '--timeout', '1')
        self.assertEqual((first_sid, other_sid, other_id), (sid, sid, rid))
        time.sleep(1.05)  # Approval waiting does not use the one-second query timeout.
        self.assertIsNone(first.poll())
        with closing(sqlite3.connect(self.file)) as reader:
            self.assertEqual(reader.execute('SELECT COUNT(*) FROM items WHERE id=17').fetchone(), (0,))
        self.policy.approve('db', rid, decided_by='web')
        replies = [json.loads(proc.communicate(timeout=8)[0]) for proc in (first, other)]
        self.assertEqual(sorted([first.returncode, other.returncode]), [0, 1], replies)
        success = next(row for row in replies if row['ok'])
        failed = next(row for row in replies if not row['ok'])
        self.assertEqual((success['session_id'], success['affected_rows']), (sid, 1))
        self.assertEqual(failed['error']['code'], 'APPROVAL_CONSUMED')
        self.assertEqual(failed['error']['request_id'], rid)
        self.assertEqual(self.query('SELECT COUNT(*) FROM items WHERE id=17')['rows'], [[1]])

    def test_wait_timeout_leaves_approved_write_for_explicit_same_session_retry(self):
        self.policy.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': True}}})
        sql = 'INSERT INTO items VALUES (18)'
        proc, rid, sid = self.waiting_query(sql, '--write', seconds=1, reason='review_disabled')
        result = json.loads(proc.communicate(timeout=4)[0])
        self.assertEqual((proc.returncode, result['error']['code'], result['error']['request_id']),
                         (6, 'APPROVAL_WAIT_TIMEOUT', rid))
        self.assertEqual(result['error'].get('ai_review_reason'), 'review_disabled')
        self.assertIn('未开启', result['error']['ai_review_message'])
        self.policy.approve('db', rid, decided_by='web')
        self.assertEqual(self.query('SELECT COUNT(*) FROM items WHERE id=18')['rows'], [[0]])
        retry = self.query(sql, '--write')
        self.assertEqual((retry['session_id'], retry['affected_rows']), (sid, 1))
        self.assertEqual(self.query('SELECT COUNT(*) FROM items WHERE id=18')['rows'], [[1]])

    def start_scoped_reviewer(self):
        from bindkit_ai import ReviewController
        from test_ai import FakeProvider, FakeVault
        import threading

        self.policy.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': True}}})
        provider = FakeProvider()
        reviewer = ReviewController(vault=FakeVault(), provider=provider)
        reviewer.save_config({'mode': 'auto', 'scopes': {'ssh': [], 'db': ['fixture']}, 'model': 'synthetic'})
        worker = threading.Thread(target=reviewer.worker, args=(self.policy,), daemon=True)
        worker.start()
        self.addCleanup(worker.join, 3)
        self.addCleanup(reviewer.service_stop)
        deadline = time.monotonic() + 3
        while not (reviewer.home / 'worker.json').exists() and worker.is_alive() and time.monotonic() < deadline:
            time.sleep(.02)
        self.assertEqual(reviewer.service_status()['pid'], os.getpid())
        return provider

    def test_waiting_cli_uses_the_independent_scoped_review_before_waiting_for_a_human(self):
        self.start_scoped_reviewer()
        sql = 'INSERT INTO items VALUES (31)'
        result = self.query(sql, '--write', '--wait-approval', '1')
        self.assertEqual(result['affected_rows'], 1)
        row, = self.policy.list_approvals('db', alias='fixture')
        self.assertEqual((row['session_id'], row['decided_by'], row['status'], row['consumes_left']),
                         (result['session_id'], 'ai', 'consumed', 0))
        self.assertEqual(self.query('SELECT COUNT(*) FROM items WHERE id=31')['rows'], [[1]])

    def test_waiting_cli_never_writes_after_model_rejection_or_invalid_output(self):
        provider = self.start_scoped_reviewer()
        provider.response = {'decision': 'reject', 'reason': 'untrusted-model-text'}
        denied = self.query('INSERT INTO items VALUES (32)', '--write', '--wait-approval', '1', rc=5)
        self.assertEqual(denied['error']['code'], 'AUTHZ_DENIED')
        self.assertEqual(self.policy.get_approval('db', denied['error']['request_id'])['decided_by'], 'ai')
        provider.response = {'decision': 'approve', 'reason': 'untrusted-model-text', 'unexpected': True}
        waiting = self.query('INSERT INTO items VALUES (33)', '--write', '--wait-approval', '1', rc=6)
        self.assertEqual(waiting['error']['ai_review_reason'], 'model_response_invalid')
        pending = self.policy.get_approval('db', waiting['error']['request_id'])
        self.assertEqual((pending['status'], pending['human_only']), ('pending', True))
        self.assertNotIn('untrusted-model-text', json.dumps([denied, waiting, pending]))
        self.assertEqual(self.query('SELECT COUNT(*) FROM items WHERE id IN (32, 33)')['rows'], [[0]])

    def test_interrupted_waiter_returns_one_result_and_never_runs_from_a_later_approval(self):
        self.policy.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': True}}})
        proc, rid, _ = self.waiting_query('INSERT INTO items VALUES (19)', '--write')
        proc.send_signal(signal.SIGINT)
        stdout, _ = proc.communicate(timeout=4)
        self.assertTrue(stdout.strip(), 'an interrupted --json waiter must return one final response')
        result = json.loads(stdout)
        self.assertEqual((proc.returncode, result['error']['code'], result['error']['request_id']),
                         (130, 'APPROVAL_WAIT_CANCELLED', rid))
        self.policy.approve('db', rid, decided_by='web')
        self.assertEqual(self.query('SELECT COUNT(*) FROM items WHERE id=19')['rows'], [[0]])

    def test_wait_denied_expired_and_changed_policy_never_execute_sql(self):
        policy = {'defaults': {'max_level': 'write', 'approval': {'write': True}}}
        for index, (decision, expected, rc) in enumerate([('deny', 'APPROVAL_DENIED', 5),
                ('expire', 'APPROVAL_EXPIRED', 6), ('allow-without-approval', 'APPROVAL_CHANGED', 1),
                ('close-session', 'TERMINAL_CLOSED', 1)]):
            with self.subTest(decision=decision):
                self.policy.write_policy('db', policy)
                sql = 'INSERT INTO items VALUES (%d)' % (20 + index)
                proc, rid, sid = self.waiting_query(sql, '--write')
                if decision == 'deny':
                    self.policy.reject('db', rid, decided_by='web')
                elif decision == 'expire':
                    record = self.policy.get_approval('db', rid)
                    self.policy._save_approval('db', dict(record, expires_at='2000-01-01T00:00:00+00:00'))
                elif decision == 'allow-without-approval':
                    self.policy.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': False}}})
                    self.policy.approve('db', rid, decided_by='web')
                else:
                    self.invoke('session', 'close', '--json', 'fixture')
                result = json.loads(proc.communicate(timeout=6)[0])
                self.assertEqual((proc.returncode, result['error']['code'], result['error']['request_id']),
                                 (rc, expected, rid), result)
        with closing(sqlite3.connect(self.file)) as reader:
            self.assertEqual(reader.execute('SELECT COUNT(*) FROM items').fetchone(), (3,))

    def test_wait_seconds_bounds_and_stable_agent_identity(self):
        for value in ('-1', '3601'):
            with self.subTest(seconds=value):
                self.query('SELECT 1', '--wait-approval', value, rc=2)
        with patch.dict(os.environ, {'BINDKIT_AGENT_ID': '', 'CODEX_THREAD_ID': ''}):
            blocked = self.query('SELECT 1', '--wait-approval', '5', rc=2)
            self.assertEqual(blocked['error']['code'], 'AGENT_ID_REQUIRED')
            self.assertIn('BINDKIT_AGENT_ID', blocked['error']['message'])
            self.assertEqual(self.query('SELECT 1', '--wait-approval', '0')['rows'], [[1]])

    def test_old_active_worker_remains_usable_but_cannot_accept_a_waiting_write(self):
        sid = self.query('SELECT 1')['session_id']
        with closing(sqlite3.connect(self.registry.catalog)) as catalog:
            catalog.execute('DELETE FROM approval_workers WHERE session_id=?', (sid,))
            catalog.commit()
        blocked = self.query('INSERT INTO items VALUES (20)', '--write', '--wait-approval', '3', rc=1)
        self.assertEqual((blocked['error']['code'], blocked['session_id']), ('APPROVAL_WAIT_UNSUPPORTED', sid))
        check = self.query('SELECT COUNT(*) FROM items')
        self.assertEqual((check['rows'], check['session_id']), ([[3]], sid))

    def test_transaction_survives_cli_calls_and_isolated_observer_sees_committed_rows(self):
        first = self.query('BEGIN', '--unsafe')
        self.assertIn('session_id', first)
        self.query('INSERT INTO items VALUES (4)', '--write')
        self.assertEqual(self.query('SELECT COUNT(*) FROM items')['rows'], [[4]])
        with patch.dict(os.environ, {'BINDKIT_AGENT_ID': 'fixture-two'}):
            other = self.query('SELECT COUNT(*) FROM items')
            self.assertNotEqual(other['session_id'], first['session_id'])
            self.assertEqual(other['rows'], [[3]])
        self.query('ROLLBACK', '--unsafe')
        self.assertEqual(self.query('SELECT COUNT(*) FROM items')['rows'], [[3]])
        self.invoke('session', 'close', '--json', 'fixture')
        self.assertNotEqual(self.query('SELECT 1')['session_id'], first['session_id'])

    def test_temp_table_bounds_empty_columns_null_and_unlimited_output(self):
        self.query('CREATE TEMP TABLE cache AS SELECT * FROM items', '--unsafe')
        result = self.query('SELECT id, NULL AS v FROM cache ORDER BY id')
        self.assertEqual(result['columns'], ['id', 'v'])
        self.assertEqual(result['rows'], [[1, None], [2, None]])
        self.assertEqual((result['returned'], result['row_count'], result['truncated'],
                          result['row_count_exact']), (2, 3, True, False))
        probe = self.query('SELECT id FROM cache', '--limit', '0')
        self.assertEqual((probe['returned'], probe['row_count'], probe['truncated']), (0, 1, True))
        empty = self.query('SELECT id AS a, id AS a FROM cache WHERE id < 0')
        self.assertEqual(empty['columns'], ['a', 'a'])
        export = self.home / 'cache.csv'
        self.query('SELECT id FROM cache ORDER BY id', '--out', str(export), '--format', 'csv')
        self.assertEqual(export.read_text(), 'id\n1\n2\n3\n')

    def test_every_statement_checks_policy_and_preserves_approval_exit_and_hint(self):
        self.policy.write_policy('db', {'version': 1, 'defaults': {'max_level': 'write',
            'allowed_tables': ['items', 'public_view'], 'approval': {'write': True}}})
        sid = self.query('SELECT id FROM items')['session_id']
        denied = self.query('SELECT id FROM private', rc=5)
        self.assertEqual(denied['error']['code'], 'AUTHZ_DENIED')
        denied = self.query('SELECT id FROM public_view', rc=5)
        self.assertEqual(denied['error']['code'], 'AUTHZ_DENIED')
        sql = 'UPDATE items SET id=9 WHERE id=1'
        guarded = self.query(sql, rc=3)
        self.assertEqual(guarded['error']['code'], 'READONLY_BLOCKED')
        immediate = self.query(sql, '--write', rc=6)
        self.assertEqual(immediate.get('session_id'), sid)
        ask = immediate['error']
        self.assertEqual(ask['code'], 'APPROVAL_REQUIRED')
        self.assertIn('/db/#/terminals?session=' + sid, ask['hint'])
        self.assertEqual(self.query('SELECT MAX(id) FROM items')['rows'], [[3]])
        self.policy.approve('db', ask['request_id'])
        self.assertEqual(self.query(sql, '--write')['affected_rows'], 1)
        self.query(sql, '--write', rc=6)
        self.assertEqual(self.query('SELECT MAX(id) FROM items')['rows'], [[9]])

    def test_manual_session_uses_same_gate_and_transcript(self):
        self.configure({'engine': 'sqlite', 'file': str(self.file), 'read_only': False})
        self.policy.write_policy('db', {'version': 1, 'defaults': {'max_level': 'write',
            'approval': {'write': True}}})
        handlers = self.cli.build_console_handlers()
        app = SimpleNamespace(tool='db', runtime_dir=str(self.runtime), handlers=handlers,
            secret=SecretStore(str(self.runtime / 'secret.json')),
            call_handler=lambda verb, *args: handlers[verb](*args))
        app.secret.setup('fixture-console-session')
        login = SimpleNamespace(nonce='fixture-browser', expires_at=time.time() + 600)
        session = web_dispatch(app, login, 'POST', [], {'alias': 'fixture'}, {})
        sid = session['id']
        def post(sql, **flags):
            return web_dispatch(app, login, 'POST', [sid, 'query'], dict(sql=sql, **flags), {})
        post('SELECT id FROM items')
        for sql in ('SELECT 1; SELECT 2', '.tables', 'ATTACH DATABASE \'other\' AS elsewhere'):
            with self.subTest(sql=sql), self.assertRaises(SessionError):
                post(sql, unsafe=True)
        sql = 'UPDATE items SET id=6'
        with self.assertRaises(SessionError) as readonly:
            post(sql)
        self.assertEqual(readonly.exception.code, 'READONLY_BLOCKED')
        with self.assertRaises(SessionError) as ask:
            post(sql, write=True)
        self.assertEqual(ask.exception.code, 'APPROVAL_REQUIRED')
        self.assertIn('request_id', ask.exception.details)
        self.assertEqual(ask.exception.details['exit_code'], 6)
        post("SELECT 'private-fixture-value' AS password")
        output = web_dispatch(app, login, 'GET', [sid, 'output'], {}, {})
        transcript = base64.b64decode(output['data']).decode()
        self.assertIn('SELECT id FROM items', transcript)
        self.assertIn('APPROVAL_REQUIRED', transcript)
        self.assertNotIn('private-fixture-value', transcript)

    def test_changed_connection_does_not_execute_on_stale_database(self):
        self.query('SELECT id FROM items')
        moved = self.home / 'new.sqlite'
        shutil.copyfile(self.file, moved)
        self.configure({'engine': 'sqlite', 'file': str(moved)})
        result = self.query('UPDATE items SET id=10', '--write', rc=1)
        self.assertEqual(result['error']['code'], 'CONNECTION_CHANGED')
        for file in (self.file, moved):
            with sqlite3.connect(file) as db:
                self.assertEqual(db.execute('SELECT max(id) FROM items').fetchone(), (3,))

    def web_approvals(self):
        from bindkit_console import ConsoleApp
        self.policy.write_policy('db', {'version': 1, 'defaults': {'max_level': 'ddl',
            'approval': {'write': True, 'ddl': True}}})
        app = ConsoleApp('db', 0, handlers=self.cli.build_console_handlers(), policy=self.policy)
        app.secret.setup('fixture-console-approval')
        login = SimpleNamespace(nonce='fixture-browser', expires_at=time.time() + 600)
        def dispatch(method, path, body=None, browser=login):
            return web_dispatch(app, browser, method, path, body or {}, {})
        return dispatch, dispatch('POST', [], {'alias': 'fixture'})['id']

    def test_resume_reruns_the_original_sql_and_flags_once_after_reload(self):
        from bindkit_console import ConsoleError
        dispatch, sid = self.web_approvals()
        sql = "UPDATE items SET id = 'token=original-fixture-value' WHERE id = 1"
        scoped = [sid, 'approvals']
        for flags in ({'write': True}, {'unsafe': True}):
            with self.assertRaises(SessionError) as first:
                dispatch('POST', [sid, 'query'], dict(sql=sql, **flags))
            self.assertEqual(first.exception.code, 'APPROVAL_REQUIRED')
            self.assertEqual(first.exception.details.get('session_id'), sid)
        listed = dispatch('GET', scoped)['approvals']
        self.assertEqual(len(listed), 2)
        self.assertTrue(all(a['can_resume'] for a in listed))
        self.assertNotIn('original-fixture-value', json.dumps(listed))
        self.assertNotIn('fingerprint', listed[0])
        one, two = (a['id'] for a in listed)
        self.assertEqual(dispatch('POST', scoped + [one, 'reject'])['approval']['status'], 'denied')
        with self.assertRaises(ConsoleError) as rejected:
            dispatch('POST', scoped + [one, 'approve'], {'resume': True})
        self.assertEqual(rejected.exception.status, 409)
        with self.assertRaises(SessionError) as altered:
            dispatch('POST', scoped + [two, 'approve'], {'resume': True, 'sql': 'SELECT 99'})
        self.assertEqual(altered.exception.status, 400)
        done = dispatch('POST', scoped + [two, 'approve'], {'resume': True})
        self.assertTrue(done['resumed'])
        with self.assertRaises(ConsoleError) as repeated:
            dispatch('POST', scoped + [two, 'approve'], {'resume': True})
        self.assertEqual(repeated.exception.status, 409)
        self.assertEqual(dispatch('GET', scoped)['approvals'], [])
        with closing(sqlite3.connect(self.file)) as db:
            self.assertEqual(db.execute('SELECT id FROM items ORDER BY rowid').fetchall(),
                             [('token=original-fixture-value',), (2,), (3,)])

    def test_inline_approval_of_agent_work_requires_the_agent_to_submit(self):
        dispatch, web_sid = self.web_approvals()
        sql = 'INSERT INTO items VALUES(44)'
        err = self.query(sql, '--write', rc=6)['error']
        row = self.policy.get_approval('db', err['request_id'])
        self.assertTrue(row.get('session_id'))
        scoped = [row['session_id'], 'approvals']
        self.assertEqual(dispatch('GET', [web_sid, 'approvals'])['approvals'], [])
        card, = dispatch('GET', scoped)['approvals']
        self.assertFalse(card['can_resume'])
        self.assertEqual(card['ai_review_reason'], 'review_disabled')
        self.assertEqual(card['ai_review_message'], err['ai_review_message'])
        self.assertFalse(dispatch('POST', scoped + [row['id'], 'approve'], {'resume': True})['resumed'])
        with closing(sqlite3.connect(self.file)) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM items').fetchone(), (3,))
        self.assertEqual(self.query(sql, '--write')['affected_rows'], 1)

    def test_changed_sql_policy_cannot_turn_a_pending_resume_into_a_direct_write(self):
        dispatch, sid = self.web_approvals()
        with self.assertRaises(SessionError) as ask:
            dispatch('POST', [sid, 'query'], {'sql': 'DELETE FROM items', 'write': True})
        rid = ask.exception.details['request_id']
        self.policy.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': False}}})
        with self.assertRaises(SessionError) as changed:
            dispatch('POST', [sid, 'approvals', rid, 'approve'], {'resume': True})
        self.assertEqual(changed.exception.code, 'APPROVAL_CHANGED')
        self.assertEqual(changed.exception.details['approval_status'], 'approved')
        self.assertTrue(any(event['decision'] == 'deny' and event['request_id'] == rid
                            for event in self.policy.read_audit('db')))
        with closing(sqlite3.connect(self.file)) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM items').fetchone(), (3,))

    def test_web_resume_rechecks_the_current_database_proof(self):
        self.configure({'engine': 'sqlite', 'file': '${WEB_APPROVAL_FILE}'})
        moved = self.home / 'other-file.sqlite'
        shutil.copyfile(self.file, moved)
        with patch.dict(os.environ, {'WEB_APPROVAL_FILE': str(self.file)}):
            dispatch, sid = self.web_approvals()
            with self.assertRaises(SessionError) as ask:
                dispatch('POST', [sid, 'query'], {'sql': 'DELETE FROM items', 'write': True})
        rid = ask.exception.details['request_id']
        with patch.dict(os.environ, {'WEB_APPROVAL_FILE': str(moved)}):
            self.assertFalse(dispatch('GET', [sid, 'approvals'])['approvals'][0]['can_resume'])
            with self.assertRaises(SessionError) as changed:
                dispatch('POST', [sid, 'approvals', rid, 'approve'], {'resume': True})
            self.assertEqual(changed.exception.code, 'CONNECTION_CHANGED')
        self.assertEqual(self.policy.get_approval('db', rid)['status'], 'pending')
        for path in (self.file, moved):
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute('SELECT COUNT(*) FROM items').fetchone(), (3,))

    def test_saved_decision_with_a_lost_query_response_never_runs_again(self):
        from bindkit_console import ConsoleError
        dispatch, sid = self.web_approvals()
        with self.assertRaises(SessionError) as ask:
            dispatch('POST', [sid, 'query'], {'sql': 'INSERT INTO items VALUES (88)', 'write': True})
        rid = ask.exception.details['request_id']
        original = Registry.request
        def lose_response(registry, *args, **kwargs):
            original(registry, *args, **kwargs)
            raise SessionError('TIMEOUT', 'SQL 客户端响应超时，请核对执行结果。', 504)
        path = [sid, 'approvals', rid, 'approve']
        with patch.object(Registry, 'request', lose_response), self.assertRaises(SessionError) as lost:
            dispatch('POST', path, {'resume': True})
        self.assertEqual(lost.exception.code, 'EXECUTION_STATE_UNKNOWN')
        self.assertEqual(lost.exception.details['approval_status'], 'approved')
        with self.assertRaises(ConsoleError) as repeated:
            dispatch('POST', path, {'resume': True})
        self.assertEqual(repeated.exception.status, 409)
        with closing(sqlite3.connect(self.file)) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM items WHERE id=88').fetchone(), (1,))

    def test_table_column_lists_keep_the_policy_target_while_from_functions_do_not(self):
        for sql in ('INSERT INTO private(id) VALUES(1)', 'CREATE TABLE private(id int)'):
            self.assertIn('private', self.policy.sql_targets(sql, 'mysql')['tables'])
        refs = self.policy.sql_targets('SELECT * FROM foo(1) JOIN public.items ON TRUE', 'postgres')
        self.assertEqual(refs['refs'], [('public', 'items')])

    def test_mysql_arithmetic_keeps_the_full_expression_when_normalizing_sql(self):
        expression = 'SELECT 4--1 AS n'
        self.assertEqual(self.cli.strip_sql_tail(expression + '; -- done', 'mysql'), expression)

    def test_changed_cli_environment_cannot_reuse_a_different_database(self):
        self.configure({'engine': 'sqlite', 'file': '${DB_FIXTURE_FILE}'})
        moved = self.home / 'another.sqlite'
        shutil.copyfile(self.file, moved)
        with patch.dict(os.environ, {'DB_FIXTURE_FILE': str(self.file)}):
            self.query('SELECT id FROM items')
        with patch.dict(os.environ, {'DB_FIXTURE_FILE': str(moved)}):
            changed = self.query('UPDATE items SET id=10', '--write', rc=1)
            self.assertEqual(changed['error']['code'], 'CONNECTION_CHANGED')
        with sqlite3.connect(self.file) as db:
            self.assertEqual(db.execute('SELECT MAX(id) FROM items').fetchone(), (3,))

    def test_policy_change_rolls_back_writes_still_in_an_open_transaction(self):
        self.query('BEGIN', '--unsafe')
        self.query('UPDATE items SET id=10', '--write')
        self.policy.write_policy('db', {'version': 1, 'defaults': {'max_level': 'ddl',
            'approval': {'ddl': False}, 'allowed_tables': ['private']}})
        result = self.query('COMMIT', '--unsafe', rc=5)
        self.assertEqual(result['error']['code'], 'AUTHZ_DENIED')
        with sqlite3.connect(self.file) as db:
            self.assertEqual(db.execute('SELECT MAX(id) FROM items').fetchone(), (3,))

    def test_idle_transaction_releases_its_write_lock_when_binding_or_policy_is_revoked(self):
        moved = self.home / 'moved.sqlite'
        shutil.copyfile(self.file, moved)
        for change in ('removed', 'unusable', 'different_database', 'policy'):
            with self.subTest(change=change), patch.dict(os.environ, {'BINDKIT_AGENT_ID': 'idle-' + change}):
                active = self.home / ('active-' + change + '.sqlite')
                shutil.copyfile(self.file, active)
                self.configure({'engine': 'sqlite', 'file': str(active)})
                self.query('BEGIN', '--unsafe')
                self.query('UPDATE items SET id=10', '--write')
                with sqlite3.connect(active, timeout=0) as writer:
                    with self.assertRaisesRegex(sqlite3.OperationalError, 'locked'):
                        writer.execute('BEGIN IMMEDIATE')
                if change == 'removed':
                    self.config.write_text('{"databases":{}}')
                elif change == 'unusable':
                    self.configure({'engine': 'sqlite', 'file': str(self.home / 'absent.sqlite')})
                elif change == 'different_database':
                    self.configure({'engine': 'sqlite', 'file': str(moved)})
                else:
                    self.policy.write_policy('db', {'version': 1, 'defaults': {'max_level': 'read'}})
                # No request is sent to the worker after the change. This writer must
                # independently obtain the lock and see the pre-transaction rows.
                with sqlite3.connect(active, timeout=4) as writer:
                    writer.execute('BEGIN IMMEDIATE')
                    self.assertEqual(writer.execute('SELECT MAX(id) FROM items').fetchone(), (3,))

    def test_recording_includes_every_requested_row_and_complete_cell(self):
        with sqlite3.connect(self.file) as db:
            db.executemany('INSERT INTO items VALUES(?)', [(i,) for i in range(4, 1040)])
        result = self.query("SELECT 'row-' || id AS label FROM items ORDER BY id", '--limit', '1037')
        row = self.registry.get('db', result['session_id'])
        data = base64.b64decode(self.registry.output(row, 0)['data']).decode()
        self.assertIn('row-1037', data)
        self.assertNotIn('row-1038', data)
        value = 'long-value-' * 10
        self.query("SELECT '%s' AS message" % value)
        data = base64.b64decode(self.registry.output(row, 0)['data']).decode()
        self.assertGreaterEqual(data.count(value), 2)

    @unittest.skipUnless(shutil.which('sqlite3'), 'fixture requires the remote sqlite3 command')
    def test_native_sqlite_over_synthetic_ssh_keeps_temporary_rows(self):
        shim = self.home / 'ssh'
        shim.write_text('#!/usr/bin/env python3\nimport os,sys\nos.execl("/bin/sh","sh","-c",sys.argv[-1])\n')
        shim.chmod(0o700)
        self.configure({'engine': 'sqlite', 'file': str(self.file), 'via_ssh': 'test-key'})
        with patch.dict(os.environ, {'PATH': str(self.home) + os.pathsep + os.environ['PATH']}):
            self.query('CREATE TEMP TABLE tmp AS SELECT * FROM items', '--unsafe')
            self.assertEqual(self.query('SELECT COUNT(*) AS n FROM tmp')['rows'], [[3]])
            self.policy.write_policy('db', {'version': 1, 'defaults': {'max_level': 'read',
                'allowed_tables': ['public_view']}})
            self.assertEqual(self.query('SELECT * FROM public_view', rc=5)['error']['code'], 'AUTHZ_DENIED')


if __name__ == '__main__':
    unittest.main()
