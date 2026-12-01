##########################################################################
#
# pgAdmin 4 - PostgreSQL Tools
#
# Copyright (C) 2013 - 2026, The pgAdmin Development Team
# This software is released under the PostgreSQL Licence
#
##########################################################################

"""Discovery of the RDS databases the session's AWS role can reach.

A role with 'discover' in AWS_IAM_ROLES lists, with its own credentials
(rds:DescribeDBInstances), the PostgreSQL instances of its account that have
IAM database authentication enabled, in its 'discover_regions' (or its
region, or AWS_IAM_DEFAULT_REGION). They become servers of the current user
in the AWS_IAM_DISCOVERY_GROUP server group, connecting with the session's
role as its db_user.

Those servers are pgAdmin's to manage: they are added and updated as the
instances are found, and removed when an instance is gone or the session's
role does not discover. Each one is marked with a discovery_id
aws-iam:<region>:<DbiResourceId>, so the user's own servers are never
touched. A region that cannot be listed keeps its servers as they are.
"""

import time

from flask import current_app, session
from flask_security import current_user

import config
from pgadmin.utils import aws_iam

DISCOVERY_PREFIX = 'aws-iam:'
SESSION_KEY = 'aws_iam_discovery'
POSTGRES_ENGINES = ('postgres', 'aurora-postgresql')


def _regions(role):
    regions = role.get('discover_regions') or \
        [role.get('region') or getattr(config, 'AWS_IAM_DEFAULT_REGION', None)]
    return [r for r in regions if r]


def _rds_client(credentials, region):
    # Deferred: boto3 is heavy, and only needed when this is used.
    import boto3
    return boto3.session.Session(region_name=region,
                                 **credentials).client('rds')


def list_databases(role):
    """(instances, failed regions) for role. Each instance is a dict with
    'id' (the instance's resource id), 'identifier', 'host', 'port',
    'dbname' and 'region'. Raises AwsIamError when the role cannot be
    assumed."""
    credentials = aws_iam.role_credentials(role)
    found, failed = [], []
    for region in _regions(role):
        try:
            pages = _rds_client(credentials, region).get_paginator(
                'describe_db_instances').paginate()
            for page in pages:
                for instance in page.get('DBInstances', []):
                    endpoint = instance.get('Endpoint') or {}
                    if instance.get('Engine') not in POSTGRES_ENGINES or \
                            not instance.get(
                                'IAMDatabaseAuthenticationEnabled') or \
                            not endpoint.get('Address') or \
                            not instance.get('DbiResourceId'):
                        continue
                    found.append({
                        'id': instance['DbiResourceId'],
                        'identifier': instance.get('DBInstanceIdentifier') or
                        endpoint['Address'],
                        'host': endpoint['Address'],
                        'port': endpoint.get('Port') or 5432,
                        'dbname': instance.get('DBName') or 'postgres',
                        'region': region,
                    })
        except Exception as e:
            # Any AWS or connection error: keep that region's servers.
            failed.append(region)
            current_app.logger.warning(
                'AWS IAM discovery: cannot list the RDS instances of %s in '
                '%s: %s', role['arn'], region, e)
    return found, failed


def _discovery_id(instance):
    return '{0}{1}:{2}'.format(DISCOVERY_PREFIX, instance['region'],
                               instance['id'])


def _region_of(discovery_id):
    parts = discovery_id[len(DISCOVERY_PREFIX):].split(':', 1)
    return parts[0] if len(parts) == 2 else None


def _group_id(user_id):
    from pgadmin.model import db, ServerGroup
    name = getattr(config, 'AWS_IAM_DISCOVERY_GROUP', None) or \
        'AWS RDS (discovered)'
    group = ServerGroup.query.filter_by(user_id=user_id, name=name).first()
    if group is None:
        group = ServerGroup(user_id=user_id, name=name)
        db.session.add(group)
        db.session.flush()
    return group.id


def _remove(servers):
    from pgadmin.model import db
    from pgadmin.tools.sqleditor.utils.query_history import QueryHistory
    from pgadmin.utils.driver import get_driver
    driver = get_driver(config.PG_DEFAULT_DRIVER)
    managers = getattr(driver, 'managers', {}).get(
        getattr(session, 'sid', None), {})
    for server in servers:
        # Close the server's connections, if this session has any.
        if str(server.id) in managers:
            try:
                driver.delete_manager(server.id)
            except Exception as e:
                current_app.logger.warning(
                    'AWS IAM discovery: could not close server %s: %s',
                    server.id, e)
        QueryHistory.clear_history(server.user_id, server.id)
        db.session.delete(server)


def sync_servers(force=False):
    """Bring the current user's discovered servers in line with the
    session's role. Without force, does nothing when the same role was
    synced less than AWS_IAM_DISCOVERY_REFRESH_SECONDS ago. Never raises:
    a failure is logged and leaves the servers as they were. Returns the
    number of servers added, updated and removed, or None when skipped."""
    if not aws_iam.is_enabled() or not current_user or \
            not current_user.is_authenticated:
        return None
    role = aws_iam.selected_role()
    role_id = role['id'] if role else None
    now = time.time()
    state = session.get(SESSION_KEY) or {}
    refresh = getattr(config, 'AWS_IAM_DISCOVERY_REFRESH_SECONDS', 300)
    if not force and state.get('role') == role_id and \
            now - state.get('at', 0) < refresh:
        return None
    session[SESSION_KEY] = {'role': role_id, 'at': now}

    from pgadmin.model import db, Server
    try:
        existing = {
            s.discovery_id: s for s in Server.query.filter(
                Server.user_id == current_user.id,
                Server.discovery_id.like(DISCOVERY_PREFIX + '%'))}
        if not role or not role.get('discover'):
            _remove(existing.values())
            db.session.commit()
            return {'added': 0, 'updated': 0, 'removed': len(existing)}

        found, failed = list_databases(role)
        db_user = aws_iam.role_db_user(role, current_user.username)
        counts = {'added': 0, 'updated': 0, 'removed': 0}
        group_id = None
        seen = set()
        for instance in found:
            discovery_id = _discovery_id(instance)
            seen.add(discovery_id)
            server = existing.get(discovery_id)
            comment = 'Discovered with the AWS role {0} in {1}'.format(
                role['arn'], instance['region'])
            if server is None:
                if group_id is None:
                    group_id = _group_id(current_user.id)
                params = dict(getattr(
                    config, 'AWS_IAM_DISCOVERY_CONNECTION_PARAMS', None) or
                    {'sslmode': 'require', 'connect_timeout': 10})
                server = Server(
                    user_id=current_user.id, servergroup_id=group_id,
                    name=instance['identifier'][:128],
                    maintenance_db=instance['dbname'][:64],
                    connection_params=params, shared=False,
                    discovery_id=discovery_id)
                db.session.add(server)
                counts['added'] += 1
            elif (server.host, server.port, server.username) != \
                    (instance['host'], instance['port'], db_user):
                counts['updated'] += 1
            server.host = instance['host']
            server.port = instance['port']
            server.username = db_user
            server.passexec_name = aws_iam.SESSION_ROLE_NAME
            server.comment = comment
        gone = [s for d, s in existing.items()
                if d not in seen and _region_of(d) not in failed]
        _remove(gone)
        counts['removed'] = len(gone)
        db.session.commit()
        return counts
    except aws_iam.AwsIamError as e:
        current_app.logger.warning('AWS IAM discovery skipped: %s', e)
    except Exception as e:
        db.session.rollback()
        current_app.logger.exception('AWS IAM discovery failed: %s', e)
    return None
