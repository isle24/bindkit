"""Real isolated database connections shared across separate dbbind processes."""
import base64
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import shutil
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
        with sqlite3.connect(self.file) as db:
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
        self.query('SELECT id FROM items')
        denied = self.query('SELECT id FROM private', rc=5)
        self.assertEqual(denied['error']['code'], 'AUTHZ_DENIED')
        denied = self.query('SELECT id FROM public_view', rc=5)
        self.assertEqual(denied['error']['code'], 'AUTHZ_DENIED')
        sql = 'UPDATE items SET id=9 WHERE id=1'
        guarded = self.query(sql, rc=3)
        self.assertEqual(guarded['error']['code'], 'READONLY_BLOCKED')
        ask = self.query(sql, '--write', rc=6)['error']
        self.assertEqual(ask['code'], 'APPROVAL_REQUIRED')
        self.assertIn('http', ask['hint'])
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
