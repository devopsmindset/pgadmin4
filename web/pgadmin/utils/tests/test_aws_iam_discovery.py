##########################################################################
#
# pgAdmin 4 - PostgreSQL Tools
#
# Copyright (C) 2013 - 2026, The pgAdmin Development Team
# This software is released under the PostgreSQL Licence
#
##########################################################################

"""Tests for the discovery of the RDS databases an AWS role reaches
(pgadmin.utils.aws_iam_discovery), and for the access request links of the
role selector (pgadmin.utils.aws_iam.role_access)."""

import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import config
from pgadmin.utils import aws_iam, aws_iam_discovery
from pgadmin.utils.route import BaseTestGenerator

ROLES = [
    {'id': 'account-ro', 'label': 'All databases (read only)',
     'arn': 'arn:aws:iam::111111111111:role/dixhub-db-readonly-dev',
     'claim_values': ['db_readonly', 'db_readwrite'],
     'db_user': 'dixhub_db_ro', 'discover': True,
     'discover_regions': ['eu-central-1', 'us-west-2']},
    {'id': 'app-rw', 'label': 'App (write)',
     'arn': 'arn:aws:iam::111111111111:role/app-db-rw',
     'claim_values': ['app_writers'], 'db_user': 'app_rw'},
    {'id': 'no-db-user', 'arn': 'arn:aws:iam::111111111111:role/x',
     'discover': True},
    {'id': 'bad-region', 'arn': 'arn:aws:iam::111111111111:role/y',
     'db_user': 'u', 'discover': True, 'discover_regions': ['mars']},
]

ACCESS = {
    'AWS_IAM_ACCESS_GROUPS': {'db_readonly': 'ent/ro', 'db_readwrite': 'rw1',
                              'app_writers': 'aw1'},
    'AWS_IAM_REQUEST_ACCESS_URL':
        'https://idm.example.com/view?entitlement={entitlement}'
        '&action=subscribe',
    'AWS_IAM_REMOVE_ACCESS_URL':
        'https://idm.example.com/view?entitlement={entitlement}',
}


class _Session(dict):
    def __init__(self, sid='s1'):
        super().__init__()
        self.sid = sid


def _instance(rid, identifier, host, port=5432, engine='postgres',
              iam=True, dbname=None):
    item = {'DbiResourceId': rid, 'DBInstanceIdentifier': identifier,
            'Engine': engine, 'IAMDatabaseAuthenticationEnabled': iam,
            'Endpoint': {'Address': host, 'Port': port}}
    if dbname:
        item['DBName'] = dbname
    return item


def _rds_client(by_region):
    """A _rds_client replacement: by_region maps a region to the instances
    DescribeDBInstances returns there, or to an exception it raises."""
    def factory(credentials, region):
        result = by_region[region]
        paginator = MagicMock()
        if isinstance(result, Exception):
            paginator.paginate.side_effect = result
        else:
            paginator.paginate.return_value = [{'DBInstances': result}]
        client = MagicMock()
        client.get_paginator.return_value = paginator
        return client
    return factory


class _Base:
    claims = {'common_name': 'jdoe', 'amr': ['db_readonly'],
              'exp': int(time.time()) + 3600}

    def setUp(self):
        unittest.TestCase.setUp(self)
        settings = {
            'SERVER_MODE': True, 'AWS_IAM_ENABLED': True,
            'AWS_IAM_ROLES': ROLES, 'AWS_IAM_ROLE_CLAIM': 'amr',
            'AWS_IAM_DEFAULT_REGION': 'eu-central-1',
            'AWS_IAM_DISCOVERY_GROUP': 'AWS RDS (discovered)',
            'AWS_IAM_DISCOVERY_REFRESH_SECONDS': 300,
            'AWS_IAM_DISCOVERY_CONNECTION_PARAMS': {'sslmode': 'require'},
        }
        settings.update(ACCESS)
        self.patches = [patch.object(config, k, v)
                        for k, v in settings.items()]
        self.session = _Session()
        self.user = SimpleNamespace(is_authenticated=True, username='jdoe',
                                    id=1)
        self.patches += [
            patch.object(aws_iam, 'session', self.session),
            patch.object(aws_iam, 'current_user', self.user),
            patch.object(aws_iam_discovery, 'session', self.session),
            patch.object(aws_iam_discovery, 'current_user', self.user),
            patch.object(aws_iam, 'role_credentials',
                         return_value={'aws_access_key_id': 'a',
                                       'aws_secret_access_key': 'b',
                                       'aws_session_token': 'c'}),
            patch.object(aws_iam.jwt_identity, 'current_token',
                         side_effect=lambda u=None: ('jwt', self.claims)),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()


class TestDiscoveryRoleConfiguration(_Base, BaseTestGenerator):
    scenarios = [('default', dict())]

    def runTest(self):
        roles = {r['id']: r for r in aws_iam.configured_roles()}
        # discover needs db_user and well-formed regions.
        self.assertEqual(sorted(roles), ['account-ro', 'app-rw'])
        self.assertTrue(roles['account-ro']['discover'])
        self.assertEqual(roles['account-ro']['discover_regions'],
                         ['eu-central-1', 'us-west-2'])
        self.assertFalse(roles['app-rw']['discover'])


class TestAccessLinks(_Base, BaseTestGenerator):
    scenarios = [('default', dict())]

    def runTest(self):
        ro = aws_iam.find_role('account-ro')
        rw = aws_iam.find_role('app-rw')
        # The user has account-ro through db_readonly: a link to give it up,
        # none to request it; the entitlement is URL-encoded.
        access = aws_iam.role_access(ro, self.claims)
        self.assertIsNone(access['request'])
        self.assertEqual(access['remove'], [
            ('db_readonly',
             'https://idm.example.com/view?entitlement=ent%2Fro')])
        # app-rw is not theirs: it can be requested.
        access = aws_iam.role_access(rw, self.claims)
        self.assertEqual(access['request'], (
            'app_writers',
            'https://idm.example.com/view?entitlement=aw1&action=subscribe'))
        self.assertEqual(access['remove'], [])
        self.assertEqual([r['id'] for r in
                          aws_iam.requestable_roles(self.claims)], ['app-rw'])
        # Only http(s) URLs, and only claim values with an entitlement. The
        # role is still listed as requestable, without a link.
        with patch.object(config, 'AWS_IAM_REQUEST_ACCESS_URL',
                          'javascript:alert({entitlement})'):
            self.assertIsNone(aws_iam.role_access(rw, self.claims)['request'])
            self.assertEqual([r['id'] for r in aws_iam.requestable_roles(
                self.claims)], ['app-rw'])
        with patch.object(config, 'AWS_IAM_ACCESS_GROUPS', {}):
            self.assertIsNone(aws_iam.role_access(rw, self.claims)['request'])


class TestDiscoverySyncsTheUsersServers(_Base, BaseTestGenerator):
    scenarios = [('default', dict())]

    def setUp(self):
        _Base.setUp(self)
        from pgadmin.model import db, Server, ServerGroup
        self.db, self.Server = db, Server
        self.ctx = self.app.test_request_context()
        self.ctx.push()
        self._cleanup()
        group = ServerGroup.query.filter_by(user_id=1).first()
        own = Server(user_id=1, servergroup_id=group.id, name='mine',
                     host='mine.example.com', port=5432,
                     maintenance_db='postgres', username='me', shared=False)
        db.session.add(own)
        db.session.commit()
        self.own_id = own.id

    def tearDown(self):
        self._cleanup()
        self.ctx.pop()
        _Base.tearDown(self)

    def _cleanup(self):
        from pgadmin.model import ServerGroup
        for s in self.Server.query.filter(
                (self.Server.name == 'mine') |
                self.Server.discovery_id.like('aws-iam:%')):
            self.db.session.delete(s)
        for g in ServerGroup.query.filter_by(name='AWS RDS (discovered)'):
            self.db.session.delete(g)
        self.db.session.commit()

    def _discovered(self):
        return {s.discovery_id: s for s in self.Server.query.filter(
            self.Server.discovery_id.like('aws-iam:%'))}

    def runTest(self):
        self.session[aws_iam.SESSION_KEY] = 'account-ro'
        eu = [_instance('db-A', 'orders-rds-dev', 'orders.eu.rds'),
              _instance('db-B', 'mysql-rds-dev', 'mysql.eu.rds',
                        engine='mysql'),
              _instance('db-C', 'no-iam-rds-dev', 'noiam.eu.rds', iam=False),
              _instance('db-D', 'reports-rds-dev', 'reports.eu.rds',
                        dbname='reports')]
        us = [_instance('db-E', 'billing-rds-dev', 'billing.us.rds')]
        with patch.object(aws_iam_discovery, '_rds_client',
                          side_effect=_rds_client({'eu-central-1': eu,
                                                   'us-west-2': us})):
            counts = aws_iam_discovery.sync_servers(force=True)
        self.assertEqual(counts, {'added': 3, 'updated': 0, 'removed': 0})
        found = self._discovered()
        self.assertEqual(sorted(found), ['aws-iam:eu-central-1:db-A',
                                         'aws-iam:eu-central-1:db-D',
                                         'aws-iam:us-west-2:db-E'])
        orders = found['aws-iam:eu-central-1:db-A']
        self.assertEqual(orders.name, 'orders-rds-dev')
        self.assertEqual(orders.username, 'dixhub_db_ro')
        self.assertEqual(orders.passexec_name, aws_iam.SESSION_ROLE_NAME)
        self.assertEqual(orders.connection_params, {'sslmode': 'require'})
        self.assertEqual(orders.maintenance_db, 'postgres')
        self.assertEqual(found['aws-iam:eu-central-1:db-D'].maintenance_db,
                         'reports')
        self.assertEqual(orders.servergroup.name, 'AWS RDS (discovered)')

        # Within the refresh interval, nothing is asked again.
        self.assertIsNone(aws_iam_discovery.sync_servers())

        # db-D is gone and db-A moved; us-west-2 cannot be listed, so its
        # server stays.
        eu = [_instance('db-A', 'orders-rds-dev', 'orders.eu.rds', port=6432)]
        with patch.object(aws_iam_discovery, '_rds_client',
                          side_effect=_rds_client({
                              'eu-central-1': eu,
                              'us-west-2': RuntimeError('AccessDenied')})):
            counts = aws_iam_discovery.sync_servers(force=True)
        self.assertEqual(counts, {'added': 0, 'updated': 1, 'removed': 1})
        found = self._discovered()
        self.assertEqual(sorted(found), ['aws-iam:eu-central-1:db-A',
                                         'aws-iam:us-west-2:db-E'])
        self.assertEqual(found['aws-iam:eu-central-1:db-A'].port, 6432)

        # A role that does not discover: the discovered servers go, the
        # user's own server stays.
        self.session[aws_iam.SESSION_KEY] = 'app-rw'
        counts = aws_iam_discovery.sync_servers()
        self.assertEqual(counts, {'added': 0, 'updated': 0, 'removed': 2})
        self.assertEqual(self._discovered(), {})
        self.assertIsNotNone(self.Server.query.get(self.own_id))


class TestRoleSelectorShowsAccessLinks(_Base, BaseTestGenerator):
    scenarios = [('default', dict())]

    def runTest(self):
        from pgadmin.misc import aws_iam as aws_iam_views
        ro = aws_iam.find_role('account-ro')
        with self.app.test_request_context(), \
                patch.object(aws_iam_views, 'current_user', self.user), \
                patch.object(aws_iam_views, 'get_logout_url',
                             return_value='/logout'), \
                patch.object(aws_iam, 'available_roles',
                             return_value=[(ro, None)]), \
                patch.object(aws_iam, 'credentials_info',
                             return_value=None):
            html, status = aws_iam_views._render()
        self.assertEqual(status, 200)
        # The role the user has: a link to review or remove that access.
        self.assertIn('You have this role through db_readonly.', html)
        self.assertIn('href="https://idm.example.com/view?entitlement='
                      'ent%2Fro"', html)
        self.assertIn('finds the databases of the account', html)
        # The role they do not have: a request link.
        self.assertIn('Roles you can request', html)
        self.assertIn('href="https://idm.example.com/view?entitlement=aw1'
                      '&amp;action=subscribe"', html)
        self.assertIn('rel="noopener noreferrer"', html)
        # A visible button on the role the user has.
        self.assertIn('>Remove access</a>', html)
        # One link to the access system per role, not two.
        self.assertEqual(html.count('entitlement=ent%2Fro'), 1)
        self.assertIn('window.confirm(', html)
        # A role without a request link is still listed.
        with self.app.test_request_context(), \
                patch.object(aws_iam_views, 'current_user', self.user), \
                patch.object(aws_iam_views, 'get_logout_url',
                             return_value='/logout'), \
                patch.object(aws_iam, 'available_roles',
                             return_value=[(ro, None)]), \
                patch.object(aws_iam, 'credentials_info',
                             return_value=None), \
                patch.object(config, 'AWS_IAM_ACCESS_GROUPS',
                             {'db_readonly': 'ent/ro'}):
            html, status = aws_iam_views._render()
        self.assertIn('Roles you can request', html)
        self.assertIn('App (write)', html)
        self.assertIn('Ask your pgAdmin administrator how to request', html)
