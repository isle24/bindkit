"""Optional wire-level tests. Both daemons use private Unix sockets and new data directories."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time
import unittest


CLI = Path(__file__).resolve().parents[1] / 'dbbind/dbbind'


class NativeTerminals(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bk-db-', dir='/tmp')
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        runtime = self.home / 'console'
        runtime.mkdir()
        (runtime / 'lib').symlink_to(CLI.parents[1] / 'bindconsole')
        self.env = dict(os.environ, HOME=tmp.name, BINDCONSOLE_HOME=str(runtime),
                        DBBIND_CONFIG=str(self.home / 'fixture.json'), BINDKIT_AGENT_ID='native-test',
                        PGUSER='fixture', PGPASSFILE=str(self.home / 'no-passwords'),
                        PGHOST=tmp.name, MYSQL_UNIX_PORT=str(self.home / 'db.sock'))

    def command(self, args, **kwargs):
        return subprocess.run(args, env=self.env, cwd=self.home, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=60, **kwargs)

    def exercise(self, engine, database, host, user, temporary):
        record = {'engine': engine, 'host': host, 'database': database, 'user': user, 'read_only': False}
        Path(self.env['DBBIND_CONFIG']).write_text(json.dumps({'databases': {'demo': record}}))

        def query(sql, *flags, rc=0):
            proc = self.command([sys.executable, str(CLI), 'exec', '--json', '--timeout', '8', *flags, 'demo', sql])
            self.assertEqual(proc.returncode, rc, proc.stdout + proc.stderr)
            return json.loads(proc.stdout)

        try:
            first = query('SELECT 3 AS n, NULL AS val')
            self.assertEqual(first['rows'], [[3, None]])
            self.assertEqual(first['columns'], ['n', 'val'])
            query('CREATE ' + temporary + ' TABLE carried (n INTEGER)', '--unsafe')
            query('BEGIN', '--unsafe')
            inserted = query('INSERT INTO carried VALUES (17),(18),(19)', '--write')
            self.assertEqual(inserted['affected_rows'], 3)
            self.assertEqual(query('UPDATE carried SET n=n+1 WHERE n>=18', '--write')['affected_rows'], 2)
            self.assertEqual(query('DELETE FROM carried WHERE n=20', '--write')['affected_rows'], 1)
            self.assertEqual(query('SELECT n FROM carried ORDER BY n')['rows'], [[17], [19]])
            query('ROLLBACK', '--unsafe')
            empty = query('SELECT n FROM carried')
            self.assertEqual(empty['rows'], [])
            self.assertEqual(empty['columns'], ['n'])
            self.assertEqual(empty['session_id'], first['session_id'])
            if engine == 'mysql':
                query('INSERT INTO carried VALUES (1),(2),(3),(4),(5),(6),(7)', '--write')
                for limit in (0, 2):
                    query('SET @fixture_visits=0')
                    # The server-side counter must only visit the returned window and probe row.
                    limited = query('SELECT 8 AS id, (@fixture_visits := @fixture_visits + 1) AS id '
                                    'FROM carried LIMIT 6', '--limit', str(limit))
                    self.assertEqual(limited['columns'], ['id', 'id'])
                    self.assertEqual(limited['rows'], [[8, n] for n in range(1, limit + 1)])
                    self.assertEqual((limited['row_count'], limited['truncated']), (limit + 1, True))
                    self.assertEqual(query('SELECT @fixture_visits AS n')['rows'], [[limit + 1]])
            else:
                policy = self.home / '.dbbind/policy.json'
                self.assertEqual(policy.parent.parent, Path(self.env['HOME']))
                for allowed in (None, ['pg_catalog', 'information_schema']):
                    policy.write_text(json.dumps({'defaults': {'max_level': 'read', 'allow_metadata': False,
                                                               'allowed_schemas': allowed}}))
                    for schema, table in (('pg_catalog', 'pg_type'), ('information_schema', 'tables')):
                        for target in (table, schema + '.' + table):
                            with self.subTest(allowed=allowed, target=target):
                                result = query('SELECT 1 FROM ' + target + ' WHERE FALSE', rc=5)
                                self.assertEqual(result['error']['code'], 'AUTHZ_DENIED')
        finally:
            self.command([sys.executable, str(CLI), 'session', 'close', '--json', 'demo'])

    @unittest.skipUnless(os.getenv('BINDKIT_TEST_PG_BINDIR'), 'requires isolated PostgreSQL fixture binaries')
    def test_postgres_session(self):
        bin_dir = Path(os.environ['BINDKIT_TEST_PG_BINDIR'])
        self.env['DBBIND_PSQL'] = str(bin_dir / 'psql')
        self.env['PGOPTIONS'] = '-c search_path=information_schema,public'
        data = self.home / 'data'
        self.command([str(bin_dir / 'initdb'), '-D', str(data), '-U', 'fixture', '-A', 'trust', '--no-locale'], check=True)
        # Socket directory contains no spaces and is 0700. TCP is disabled.
        args = [str(bin_dir / 'pg_ctl'), '-D', str(data)]
        self.command([*args, '-l', str(self.home / 'postgres.log'), '-o',
                      "-h '' -k " + str(self.home), '-w', 'start'], check=True)
        try:
            self.exercise('postgres', 'postgres', str(self.home), 'fixture', 'TEMP')
        finally:
            self.command([*args, '-m', 'immediate', '-w', 'stop'], check=True)

    @unittest.skipUnless(os.getenv('BINDKIT_TEST_MYSQLD'), 'requires isolated MySQL fixture binaries')
    def test_mysql_session(self):
        mysqld = Path(os.environ['BINDKIT_TEST_MYSQLD'])
        mysql = os.environ.get('BINDKIT_TEST_MYSQL', 'mysql')
        data, sock = self.home / 'data', self.home / 'db.sock'
        data.mkdir()
        base = [str(mysqld), '--no-defaults', '--datadir=' + str(data)]
        self.command([*base, '--initialize-insecure'], check=True)
        proc = subprocess.Popen([*base, '--skip-networking', '--mysqlx=OFF', '--socket=' + str(sock),
                                 '--pid-file=' + str(self.home / 'pid'), '--log-error=' + str(self.home / 'mysql.log')],
                                cwd=self.home, env=self.env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            # This client cannot fall back to the machine's normal MySQL socket.
            argv = [mysql, '--no-defaults', '--protocol=SOCKET', '--socket=' + str(sock)]
            client = self.home / 'mysql-fixture'
            client.write_text('#!/bin/sh\nexec ' + shlex.join(argv) + ' "$@"\n')
            client.chmod(0o700)
            self.env['DBBIND_MYSQL'] = str(client)
            deadline = time.monotonic() + 25
            while not sock.is_socket() and proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.1)
            self.assertTrue(sock.is_socket(), 'Private MySQL socket did not open')
            self.command([*argv, '-uroot', '-e', 'CREATE DATABASE fixture'], check=True)
            self.exercise('mysql', 'fixture', 'localhost', 'root', 'TEMPORARY')
        finally:
            proc.terminate()
            proc.wait(timeout=20)
