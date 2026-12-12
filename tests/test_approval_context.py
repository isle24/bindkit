import importlib.util
import inspect
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class ApprovalContextTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = patch.dict(os.environ, {'HOME': self.tmp.name,
            'BINDCONSOLE_HOME': str(Path(self.tmp.name) / '.bindconsole')})
        self.env.start()
        self.addCleanup(self.env.stop)
        spec = importlib.util.spec_from_file_location('context_policy', ROOT / 'bindconsole/bindkit_policy.py')
        self.p = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.p)
        self.p.write_policy('ssh', {'version': 1, 'defaults': {'sudo': 'ask'},
                                  'servers': {'demo': {'allowed_users': ['app']}}})
        self.context = {'managed': True, 'target_user': 'root', 'target_uid': 0,
                        'command': 'id', 'connection': {'host': 'server.example.com',
                            'user': 'operator', 'port': 22, 'revision': 1}}

    def gate(self, command='id', context=None):
        self.assertIn('context', inspect.signature(self.p.gate_ssh).parameters,
                      'SSH gate must bind the execution identity/context')
        return self.p.gate_ssh('demo', command, context=context or self.context)

    def approve(self, result):
        self.p.approve('ssh', result['request_id'])

    def test_root_plan_requires_approval_even_without_sudo_text(self):
        self.assertEqual(self.gate()['decision'], 'ask')

    def test_older_workers_manual_commands_and_non_session_approvals_cannot_receive_agent_root(self):
        for requester, sid in [('ai', None), ('ai', 'older-worker'), ('web', 'manual')]:
            gate = self.p.gate_ssh('demo', 'id', context=dict(self.context, session_id=sid), requester=requester)
            rid = gate['request_id']
            ap = self.p.get_approval('ssh', rid)
            self.assertFalse(self.p.can_grant_agent_root(ap))
            with self.assertRaises(ValueError):
                self.p.approve_agent_root(rid, 5)

    def test_persistent_root_always_requires_a_human_duration_even_with_sudo_allow(self):
        self.p.write_policy('ssh', {'defaults': {'sudo': 'allow'}})
        context = dict(self.context, session_id='agent', operation='agent_root')
        gate = self.gate('sudo -i', context)
        self.assertEqual(gate['decision'], 'ask')
        rid = gate['request_id']
        with self.assertRaises(ValueError):
            self.p.approve('ssh', rid, consumes=10, ttl_s=300)
        self.p.approve_agent_root(rid, 2)
        self.assertTrue(self.p.end_agent_root(rid, 'agent', 'demo', 'web', '撤销'))
        with self.p.terminal_approval_request(expected=rid):
            self.assertEqual(self.gate('sudo -i', context)['decision'], 'deny')
        self.assertEqual(self.gate('id')['decision'], 'allow')

    def test_timed_operator_permission_applies_only_to_this_humans_manual_input(self):
        self.p.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': True}}})
        sql = 'INSERT INTO notes VALUES (73)'

        def query(actor, sid='shared'):
            return self.p.gate_db('demo', sql, 'sqlite', 'main', requested_write=True, requester=actor,
                context={'connection': {'session_id': sid}, 'operation': 'exec'})

        waiting = query('ai')['request_id']
        future = self.p.time.time() + 30
        revision = self.p.policy_revision('db')
        with self.p.manual_session_authorization('db', 'demo', 'shared', owner_scope='first', expires_at=future,
                                                 revision=revision):
            self.assertEqual(self.p.operator_owner(), 'first')
            self.assertEqual(query('web')['decision'], 'allow')
            self.assertEqual(query('ai')['request_id'], waiting)
            self.assertEqual(query('web', 'other')['decision'], 'ask')
            with self.p.terminal_approval_request(expected=waiting):
                self.assertEqual(query('web')['decision'], 'deny')
            self.p.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': True}, 'approval_ttl_s': 300}})
            self.assertEqual(query('web')['decision'], 'ask')
            self.p.write_policy('db', {'defaults': {'max_level': 'read'}})
            self.assertEqual(query('web')['decision'], 'deny')
        self.assertIsNone(self.p.operator_owner())
        self.assertEqual(self.p.get_approval('db', waiting)['status'], 'pending')
        self.assertTrue(any(r['actor'] == 'web' and r['decision'] == 'allow' and '限时' in (r.get('note') or '')
                            for r in self.p.read_audit('db')))

        self.p.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': True}}})
        with self.p.manual_session_authorization('db', 'demo', 'shared', owner_scope='first', expires_at=future - 60,
                                                 revision=revision):
            first = query('web')['request_id']
        with self.p.manual_session_authorization('db', 'demo', 'shared', owner_scope='second'):
            second = query('web')['request_id']
        self.assertEqual(len({first, second, waiting}), 3)
        self.p.approve('db', first)
        self.assertEqual(query('ai')['request_id'], waiting)
        with self.p.manual_session_authorization('db', 'demo', 'shared', owner_scope='second'):
            self.assertEqual(query('web')['request_id'], second)

    def test_each_approval_links_to_its_workspace_on_the_running_console(self):
        self.p.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': True}}})
        console = SimpleNamespace(running_console_url=lambda: 'http://127.0.0.1:18500/')
        with patch.dict('sys.modules', {'bindkit_console': console}):
            ssh = self.gate()
            sql = self.p.gate_db('demo', 'UPDATE items SET n=1', 'sqlite', 'main', True)
        for tool, gate in [('ssh', ssh), ('db', sql)]:
            self.assertEqual(gate['decision'], 'ask')
            self.assertIn('http://127.0.0.1:18500/' + tool + '/#/approvals', gate['hint'])

    def test_batch_redacts_each_step_and_keeps_the_raw_fingerprint(self):
        commands = ['export token=fixture-sensitive', 'pwd', 'printf "last step"',
                    'export password=fixture-more;pwd', 'run --password fixture-extra&&id']
        context = dict(self.context, operation='sudo_batch', commands=commands)
        first = self.gate('batch', context)
        row = self.p.get_approval('ssh', first['request_id'])
        self.assertIn('"pwd"', row['target'])
        expected = ['export token=***', 'pwd', 'printf "last step"', 'export password=***;pwd', 'run --password ***&&id']
        display = json.loads(row['target'])
        self.assertEqual(display['commands'], expected)
        self.assertEqual(display['target_uid'], 0)
        self.assertEqual(display['connection'], self.context['connection'])
        changed = self.gate('batch', dict(context, commands=['export token=fixture-other', *commands[1:]]))
        self.assertNotEqual(changed['request_id'], first['request_id'])
        self.approve(first)
        permitted = self.gate('batch', context)
        self.p.finish_approval('ssh', first['request_id'], permitted['approval_lease'], True)
        for audit in self.p.read_audit('ssh'):
            if audit['request_id'] == first['request_id']:
                self.assertEqual(json.loads(audit['target'])['commands'], expected, audit['decision'])
        self.assertNotIn('fixture-sensitive', json.dumps(self.p.list_approvals('ssh') + self.p.read_audit('ssh')))

    def test_invalid_or_incomplete_review_display_cannot_be_approved(self):
        context = dict(self.context, operation='sudo_batch', commands=['pwd', 'id'])
        first = self.gate('batch', context)
        row = self.p.get_approval('ssh', first['request_id'])
        original = json.loads(row['target'])
        for broken in ('{', json.dumps(dict(original, commands=[])), json.dumps(dict(original, commands=['pwd']))):
            self.p._save_approval('ssh', dict(row, target=broken))
            with self.assertRaises(ValueError):
                self.approve(first)
            self.assertEqual(self.p.get_approval('ssh', first['request_id'])['status'], 'pending')
        fresh = self.gate('batch', context)
        self.assertNotEqual(fresh['request_id'], first['request_id'])
        with self.assertRaises(ValueError):
            self.approve(first)
        self.approve(fresh)

    def test_allowlisted_ordinary_target_is_exempt_but_uid_zero_is_not(self):
        ordinary = dict(self.context, target_user='app', target_uid=1001, approval_exempt=True)
        self.assertEqual(self.gate(context=ordinary)['decision'], 'allow')
        disguised = dict(ordinary, target_uid=0)
        self.assertEqual(self.gate(context=disguised)['decision'], 'ask')

    def test_changed_connection_does_not_consume_prior_approval(self):
        first = self.gate()
        self.approve(first)
        changed = dict(self.context, connection=dict(self.context['connection'], revision=2))
        result = self.gate(context=changed)
        self.assertEqual(result['decision'], 'ask')
        self.assertNotEqual(first['request_id'], result['request_id'])

    def test_authentication_failure_releases_reserved_approval(self):
        first = self.gate()
        self.approve(first)
        permitted = self.gate()
        self.assertTrue(permitted.get('approval_lease'))
        self.p.finish_approval('ssh', permitted['consumed_approval'],
                               permitted['approval_lease'], started=False)
        retry = self.gate()
        self.assertEqual(retry['decision'], 'allow')
        self.assertTrue(retry.get('approval_lease'))

    def test_reserved_approval_is_not_audited_as_execution_consumed(self):
        first = self.gate()
        self.approve(first)
        permitted = self.gate()
        decisions = [row['decision'] for row in self.p.read_audit('ssh')]
        self.assertIn('reserve', decisions)
        self.assertNotIn('consume', decisions)
        self.p.finish_approval('ssh', first['request_id'], permitted['approval_lease'], started=None)
        self.assertEqual(self.p.get_approval('ssh', first['request_id'])['status'], 'consumed')

    def test_manual_ssh_approval_records_the_operator_that_ran_it(self):
        def gate():
            return self.p.gate_ssh('demo', 'id', requester='web', context=self.context)
        request = gate()['request_id']
        self.p.approve('ssh', request)
        lease = gate()['approval_lease']
        self.p.finish_approval('ssh', request, lease, started=True)
        rows = [r for r in self.p.read_audit('ssh') if r['request_id'] == request and r['decision'] == 'consume']
        self.assertEqual([r['actor'] for r in rows], ['web'])

    def test_database_approval_binds_connection_and_policy(self):
        self.p.write_policy('db', {'version': 1, 'defaults': {'max_level': 'write', 'approval': {'write': True}}})
        sql = 'UPDATE items SET value=1'
        first = self.p.gate_db('demo', sql, 'mysql', 'demo', requested_write=True,
                               context={'connection': {'host': 'db.example.com', 'revision': 1}, 'operation': 'exec'})
        self.p.approve('db', first['request_id'])
        changed = self.p.gate_db('demo', sql, 'mysql', 'demo', requested_write=True,
                               context={'connection': {'host': 'db.example.com', 'revision': 2}, 'operation': 'exec'})
        self.assertEqual(changed['decision'], 'ask')
        self.assertNotEqual(first['request_id'], changed['request_id'])

    def test_concurrent_request_cannot_share_execution_lease(self):
        first = self.gate()
        self.approve(first)
        permitted = self.gate()
        blocked = self.gate()
        self.assertEqual(blocked['decision'], 'ask')
        self.assertEqual(blocked['request_id'], first['request_id'])
        self.assertEqual(len(self.p.list_approvals('ssh')), 1)
        self.p.finish_approval('ssh', first['request_id'], permitted['approval_lease'], started=True)
        self.assertEqual(self.p.get_approval('ssh', first['request_id'])['status'], 'consumed')

    def test_execution_lease_blocks_duplicate_after_authorization_expiry(self):
        first = self.gate()
        self.approve(first)
        permitted = self.gate()
        ap = self.p.get_approval('ssh', first['request_id'])
        ap['expires_at'] = self.p._iso(self.p._now() - self.p.timedelta(seconds=1))
        self.p._save_approval('ssh', ap)
        blocked = self.gate()
        self.assertTrue(blocked.get('busy'), blocked)
        self.assertEqual(blocked['request_id'], first['request_id'])
        self.assertEqual(len(self.p.list_approvals('ssh')), 1)
        self.p.finish_approval('ssh', first['request_id'], permitted['approval_lease'], started=None)

    def test_approval_lock_failure_cannot_decide_or_execute(self):
        first = self.gate()
        with patch('fcntl.flock', side_effect=OSError('synthetic lock failure')):
            with self.assertRaises(OSError):
                self.p.approve('ssh', first['request_id'])
            blocked = self.gate()
            self.assertEqual(blocked['decision'], 'deny')
        self.assertEqual(self.p.get_approval('ssh', first['request_id'])['status'], 'pending')

    def test_waited_approval_is_human_once_and_bound_to_the_exact_request(self):
        ctx = dict(self.context, session_id='worker-sid')
        first = self.gate('id', ctx)
        self.assertEqual(self.p.get_approval('ssh', first['request_id']).get('session_id'), 'worker-sid')
        with self.p.terminal_approval_request(waiting=True):
            waiting = self.gate('id', ctx)
        rid = waiting['request_id']
        self.assertEqual(rid, first['request_id'])
        self.assertTrue(waiting['human_only'])
        with self.assertRaises(ValueError):
            self.p.approve('ssh', rid, decided_by='ai')
        self.assertEqual(self.p.approve('ssh', rid, consumes=5)['consumes_left'], 1)
        another = self.gate('pwd', ctx)
        self.approve(another)
        with self.p.terminal_approval_request(waiting=True, expected=rid):
            mismatch = self.gate('pwd', ctx)
            self.assertEqual(mismatch['code'], 'APPROVAL_CHANGED')
            self.assertEqual(self.p.get_approval('ssh', another['request_id'])['status'], 'approved')
            allowed = self.gate('id', ctx)
            self.assertEqual(allowed['consumed_approval'], rid)
            self.p.finish_approval('ssh', rid, allowed['approval_lease'], started=True)
            self.assertEqual(self.gate('id', ctx)['code'], 'APPROVAL_CONSUMED')

    def test_terminal_decisions_reject_expired_misbound_and_plain_text_requests(self):
        ctx = dict(self.context, session_id='original')
        rid = self.gate('id', ctx)['request_id']
        row = self.p.get_approval('ssh', rid)
        self.assertEqual(row.get('session_id'), 'original')
        for sid, alias in [('different', 'demo'), ('original', 'other')]:
            with self.subTest(sid=sid, alias=alias), self.assertRaises(ValueError):
                self.p.decide_terminal_approval('ssh', rid, sid, alias, True)
        self.assertEqual(self.p.get_approval('ssh', rid)['status'], 'pending')
        plain = dict(row, session_id=None, target='original')
        self.assertFalse(self.p.approval_matches_session(plain, 'ssh', 'demo', 'original'))
        self.assertFalse(self.p.approval_matches_session(dict(row, session_id='wrong'), 'ssh', 'demo', 'wrong'))
        self.p._save_approval('ssh', dict(row, expires_at=self.p._iso(self.p._now() - self.p.timedelta(seconds=2))))
        with self.assertRaises(ValueError):
            self.p.decide_terminal_approval('ssh', rid, 'original', 'demo', True)

    def test_session_sql_review_masks_literals_and_shows_the_entire_statement(self):
        self.p.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': True}}})
        sql = ("UPDATE items SET password='private-fixture' WHERE tenant='school-a' /* " + 'detail ' * 120
               + '*/ AND id=718 AND enabled=1')
        result = self.p.gate_db('demo', sql, 'sqlite', 'main', requested_write=True,
            context={'operation': 'exec', 'connection': {'session_id': 'database-worker'}})
        row = self.p.get_approval('db', result['request_id'])
        self.assertNotIn('private-fixture', row['target'])
        self.assertIn("WHERE tenant='school-a'", row['target'])
        self.assertIn('AND id=718 AND enabled=1', row['target'])
        target = json.loads(row['target'])
        self.assertEqual((target['write'], target['unsafe']), (True, False))
        self.assertLessEqual(len(self.p.read_audit('db')[0]['target']), self.p.TARGET_TRUNCATE + 1)
        self.p._save_approval('db', dict(row, target=row['target'].replace('718', '111')))
        with self.assertRaises(ValueError):
            self.p.decide_terminal_approval('db', row['id'], 'database-worker', 'demo', True)

    def test_denied_sql_resume_does_not_copy_credential_literals_into_audit(self):
        self.p.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': True}}})
        sql = "INSERT INTO items(password) VALUES ('private-audit-fixture')"
        args = {'requested_write': True, 'context': {'operation': 'exec', 'connection': {'session_id': 'db-worker'}}}
        rid = self.p.gate_db('demo', sql, 'sqlite', 'main', **args)['request_id']
        self.p.decide_terminal_approval('db', rid, 'db-worker', 'demo', True)
        self.p.write_policy('db', {'defaults': {'max_level': 'read'}})
        with self.p.terminal_approval_request(expected=rid):
            self.assertEqual(self.p.gate_db('demo', sql, 'sqlite', 'main', **args)['decision'], 'deny')
        self.assertNotIn('private-audit-fixture', json.dumps(self.p.read_audit('db')))

    def test_credential_column_inserts_mask_separate_values_in_review_and_audit(self):
        self.p.write_policy('db', {'defaults': {'max_level': 'write', 'approval': {'write': True}}})
        for name, value in [('api_key', "'mock-api-value'"), ('"api-key"', "'mock-hyphenated'"), ('pwd', '83471692')]:
            with self.subTest(name=name):
                sql = 'INSERT INTO accounts(%s) VALUES (%s)' % (name, value)
                gate = self.p.gate_db('demo', sql, 'sqlite', 'main', True,
                    context={'operation': 'exec', 'connection': {'session_id': 'db-worker'}})
                rec = self.p.get_approval('db', gate['request_id'])
                self.assertNotIn(value.strip("'"), rec['target'])
                self.assertNotIn(value.strip("'"), json.dumps(self.p.read_audit('db')))
                self.p.decide_terminal_approval('db', rec['id'], 'db-worker', 'demo', True)

    def test_invalid_deadlines_cannot_be_approved_or_consumed(self):
        with patch.object(sys, 'path', [str(ROOT / 'bindconsole'), *sys.path]):
            from bindkit_console import ApprovalStore
        for command, expiry in [('id -u', None), ('id -g', 'unparseable')]:
            with self.subTest(expiry=expiry):
                ctx = dict(self.context, session_id='worker-sid')
                with self.p.terminal_approval_request(waiting=True):
                    rid = self.gate(command, ctx)['request_id']
                row = self.p.get_approval('ssh', rid)
                corrupt = dict(row)
                if expiry is None:
                    del corrupt['expires_at']
                else:
                    corrupt['expires_at'] = expiry
                self.p._save_approval('ssh', corrupt)
                with self.assertRaises(ValueError):
                    self.p.decide_terminal_approval('ssh', rid, 'worker-sid', 'demo', True)
                self.p._save_approval('ssh', dict(corrupt, status='approved', decided_by='web'))
                with self.p.terminal_approval_request(waiting=True, expected=rid):
                    self.assertEqual(self.gate(command, ctx)['code'], 'APPROVAL_EXPIRED')
                self.assertEqual(self.p.get_approval('ssh', rid)['status'], 'expired')
                self.assertIs(ApprovalStore.public(row).get('human_only'), True)
        normal = self.p.get_approval('ssh', self.gate()['request_id'])
        self.assertIs(ApprovalStore.public(normal).get('human_only'), False)

    def test_ai_compare_and_set_rejects_stale_request_or_policy(self):
        first = self.gate()
        self.assertIn('expected_fingerprint', inspect.signature(self.p.approve).parameters)
        with self.assertRaises(ValueError):
            self.p.approve('ssh', first['request_id'], expected_fingerprint='different')
        revision = self.p.policy_revision('ssh')
        self.p.write_policy('ssh', {'version': 1, 'defaults': {'sudo': 'deny'}})
        with self.assertRaises(ValueError):
            self.p.approve('ssh', first['request_id'], expected_policy_revision=revision)
        self.assertEqual(self.p.get_approval('ssh', first['request_id'])['status'], 'pending')

    def test_ai_decider_is_recorded_as_ai_in_audit(self):
        first = self.gate()
        self.p.approve('ssh', first['request_id'], decided_by='ai')
        entries = self.p.read_audit('ssh')
        decided = [x for x in entries if x.get('decision') == 'approve']
        self.assertEqual(decided[-1]['actor'], 'ai')


if __name__ == '__main__':
    unittest.main()
