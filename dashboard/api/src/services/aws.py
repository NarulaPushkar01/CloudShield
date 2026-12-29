"""Read-only AWS onboarding and one explicit, approved containment adapter."""
import os
import networkx as nx
from botocore.config import Config

CONFIG=Config(connect_timeout=5,read_timeout=15,retries={'max_attempts':2,'mode':'standard'})


def session_for(env):
    import boto3
    result=boto3.client('sts',config=CONFIG).assume_role(RoleArn=env['role_arn'],ExternalId=env['external_id'],RoleSessionName='CloudShield')
    c=result['Credentials']
    session=boto3.Session(aws_access_key_id=c['AccessKeyId'],aws_secret_access_key=c['SecretAccessKey'],aws_session_token=c['SessionToken'],region_name=env['region'])
    identity=session.client('sts',config=CONFIG).get_caller_identity()
    if identity['Account']!=env['account_id']:
        raise ValueError('Role returned a different AWS account.')
    return session


def inventory(env):
    session=session_for(env)
    g=nx.DiGraph()
    ec2=session.client('ec2',config=CONFIG)
    prefix=env['id']+':'
    for page in ec2.get_paginator('describe_instances').paginate():
        for reservation in page['Reservations']:
            for i in reservation['Instances']:
                tags={t['Key']:t['Value'] for t in i.get('Tags',[])}
                rid=i['InstanceId']; subnet=i.get('SubnetId')
                g.add_node(prefix+rid,raw_asset_id=rid,name=tags.get('Name',rid),type='compute',criticality=tags.get('Criticality','UNKNOWN').upper(),
                    instance_profile=i.get('IamInstanceProfile',{}).get('Arn'),security_groups=[sg['GroupId'] for sg in i.get('SecurityGroups',[])],environment_id=env['id'],private_ip=i.get('PrivateIpAddress'),public_ip=i.get('PublicIpAddress'),
                    subnet_id=subnet,vpc_id=i.get('VpcId'),is_internet_facing=bool(i.get('PublicIpAddress')))
                if subnet:
                    g.add_node(prefix+subnet,name=subnet,raw_asset_id=subnet,type='network',criticality='UNKNOWN',environment_id=env['id'])
                    g.add_edge(prefix+rid,prefix+subnet,relation='in_subnet')
    rds=session.client('rds',config=CONFIG)
    for page in rds.get_paginator('describe_db_instances').paginate():
        for db in page['DBInstances']:
            rid=db['DBInstanceIdentifier']
            g.add_node(prefix+rid,raw_asset_id=rid,name=rid,type='database',criticality='UNKNOWN',arn=db['DBInstanceArn'],environment_id=env['id'],is_internet_facing=db.get('PubliclyAccessible',False))
    # Account-wide resources are attached to the configured primary region, explicitly marked.
    s3=session.client('s3',config=CONFIG)
    for page in s3.get_paginator('list_buckets').paginate():
        for bucket in page.get('Buckets',[]):
            rid=bucket['Name']
            g.add_node(prefix+rid,raw_asset_id=rid,name=rid,type='storage',criticality='UNKNOWN',arn='arn:aws:s3:::'+rid,environment_id=env['id'],scope='account')
    iam=session.client('iam',config=CONFIG)
    for page in iam.get_paginator('list_roles').paginate():
        for role in page['Roles']:
            rid=role['RoleName']
            g.add_node(prefix+rid,raw_asset_id=rid,name=rid,type='iam',criticality='UNKNOWN',arn=role['Arn'],environment_id=env['id'],scope='account')
    if os.getenv('CLOUDSHIELD_EXTENDED_AWS_INVENTORY')=='true':
        # Explicitly opt in because these APIs need additional read-only permissions.
        for page in iam.get_paginator('list_instance_profiles').paginate():
            for profile in page['InstanceProfiles']:
                for role in profile.get('Roles',[]):
                    role_id=prefix+role['RoleName']
                    for node,attrs in list(g.nodes(data=True)):
                        if attrs.get('instance_profile')==profile['Arn'] and role_id in g:
                            g.add_edge(node,role_id,relation='uses_role',evidence=profile['Arn'])
        secrets_client=session.client('secretsmanager',config=CONFIG)
        for page in secrets_client.get_paginator('list_secrets').paginate():
            for secret in page.get('SecretList',[]):
                g.add_node(prefix+secret['ARN'],raw_asset_id=secret['ARN'],arn=secret['ARN'],name=secret['Name'],type='security',native_type='secretsmanager',environment_id=env['id'],criticality='UNKNOWN',rotation_enabled=secret.get('RotationEnabled',False))
        for page in ec2.get_paginator('describe_security_groups').paginate():
            for group in page['SecurityGroups']:
                gid=prefix+group['GroupId'];g.add_node(gid,raw_asset_id=group['GroupId'],name=group['GroupName'],type='network',native_type='security_group',environment_id=env['id'],criticality='UNKNOWN')
                for node,attrs in list(g.nodes(data=True)):
                    if group['GroupId'] in attrs.get('security_groups',[]):g.add_edge(gid,node,relation='protects',evidence='EC2 security group attachment')
    return g


def isolate_host(env, raw_asset_id, before_apply=None):
    if os.getenv('CLOUDSHIELD_ALLOW_LIVE_ACTIONS')!='true':
        raise ValueError('Live containment is disabled by configuration.')
    sg=env.get('quarantine_security_group')
    if not sg:
        raise ValueError('Configure a quarantine security group for this environment.')
    client=session_for(env).client('ec2',config=CONFIG)
    group=client.describe_security_groups(GroupIds=[sg])['SecurityGroups'][0]
    instance=client.describe_instances(InstanceIds=[raw_asset_id])['Reservations'][0]['Instances'][0]
    if group.get('IpPermissions') or group.get('IpPermissionsEgress') or group['VpcId']!=instance['VpcId']:
        raise ValueError('Quarantine group must have no ingress/egress rules and match the instance VPC.')
    old=[g['GroupId'] for g in instance['SecurityGroups']]
    if set(old)=={sg}:
        return {'already_applied':True,'previous_security_groups':old,'provider_reference':None}
    if before_apply: before_apply({'previous_security_groups':old,'quarantine_security_group':sg,'instance_id':raw_asset_id})
    result=client.modify_instance_attribute(InstanceId=raw_asset_id,Groups=[sg])
    verified=client.describe_instances(InstanceIds=[raw_asset_id])['Reservations'][0]['Instances'][0]
    if {g['GroupId'] for g in verified['SecurityGroups']}!={sg}:
        raise ValueError('AWS accepted the request but quarantine could not be verified. Check the instance before retry.')
    return {'previous_security_groups':old,'quarantine_security_group':sg,'provider_reference':result['ResponseMetadata']['RequestId']}


def restore_host(env,raw_asset_id,previous,quarantine,before_apply=None):
    if os.getenv('CLOUDSHIELD_ALLOW_LIVE_ACTIONS')!='true':raise ValueError('Live response disabled.')
    if not previous or not quarantine:raise ValueError('Verified isolation history is required.')
    client=session_for(env).client('ec2',config=CONFIG)
    current=client.describe_instances(InstanceIds=[raw_asset_id])['Reservations'][0]['Instances'][0]
    if {g['GroupId'] for g in current['SecurityGroups']}!=set([quarantine]):raise ValueError('Instance groups changed since isolation. Reconcile manually.')
    groups=client.describe_security_groups(GroupIds=previous)['SecurityGroups']
    if len(groups)!=len(previous) or any(g['VpcId']!=current['VpcId'] for g in groups):raise ValueError('Previous security groups are missing or belong to another VPC.')
    if before_apply:before_apply({'instance_id':raw_asset_id,'restore_security_groups':previous})
    response=client.modify_instance_attribute(InstanceId=raw_asset_id,Groups=previous)
    verified=client.describe_instances(InstanceIds=[raw_asset_id])['Reservations'][0]['Instances'][0]
    if {g['GroupId'] for g in verified['SecurityGroups']}!=set(previous):raise ValueError('Restore could not be verified.')
    return {'restored_security_groups':previous,'provider_reference':response['ResponseMetadata']['RequestId']}


def revoke_role(env,role_name,before_apply=None):
    if os.getenv('CLOUDSHIELD_ALLOW_LIVE_ACTIONS')!='true':raise ValueError('Live response disabled.')
    import json
    from datetime import datetime,timezone
    client=session_for(env).client('iam',config=CONFIG)
    # Prevent revoking the role that this deployment uses for response.
    if env['role_arn'].split('/')[-1]==role_name:raise ValueError('Cannot revoke the configured execution role.')
    cutoff=datetime.now(timezone.utc).isoformat()
    policy={'Version':'2012-10-17','Statement':[{'Effect':'Deny','Action':'*','Resource':'*','Condition':{'DateLessThan':{'aws:TokenIssueTime':cutoff}}}]}
    if before_apply:before_apply({'role':role_name,'cutoff':cutoff,'policy_name':'CloudShieldRevokeOlderSessions'})
    client.put_role_policy(RoleName=role_name,PolicyName='CloudShieldRevokeOlderSessions',PolicyDocument=json.dumps(policy))
    result=client.get_role_policy(RoleName=role_name,PolicyName='CloudShieldRevokeOlderSessions')
    actual=result['PolicyDocument']
    if isinstance(actual,str):
        from urllib.parse import unquote
        actual=json.loads(unquote(actual))
    if actual!=policy:raise ValueError('Revocation policy could not be verified.')
    return {'policy_name':'CloudShieldRevokeOlderSessions','cutoff':cutoff,'message':'Existing sessions issued before cutoff are denied by policy; allow for IAM propagation.'}


def rotate_secret(env,secret_id,before_apply=None):
    if os.getenv('CLOUDSHIELD_ALLOW_LIVE_ACTIONS')!='true':raise ValueError('Live response disabled.')
    client=session_for(env).client('secretsmanager',config=CONFIG)
    details=client.describe_secret(SecretId=secret_id)
    if not details.get('RotationEnabled') or not details.get('RotationLambdaARN'):raise ValueError('A configured and enabled secret rotation Lambda is required.')
    import uuid
    token=uuid.uuid4().hex
    if before_apply:before_apply({'secret_id':secret_id,'request_token':token})
    result=client.rotate_secret(SecretId=secret_id,ClientRequestToken=token,RotateImmediately=True)
    return {'provider_reference':result.get('VersionId'),'message':'Rotation requested. Check AWS for completion; credentials are not returned.','verification':'provider_accepted'}


def simulated_inventory(env):
    """Fallback realistic cloud inventory when AWS credentials are not configured in lab mode."""
    import json
    from pathlib import Path
    candidates = [
        Path('/app/shared/mock_data/asset_graph.json'),
        Path(__file__).resolve().parent.parent.parent.parent.parent / 'shared' / 'mock_data' / 'asset_graph.json',
        Path('shared/mock_data/asset_graph.json')
    ]
    mock_file = next((p for p in candidates if p.exists()), None)
    if not mock_file:
        raise RuntimeError("Mock asset graph not found.")
    raw = json.loads(mock_file.read_text(encoding='utf-8'))
    base_g = nx.node_link_graph(raw, edges='links' if 'links' in raw else 'edges')
    g = nx.DiGraph()
    prefix = env['id'] + ':'
    for n, data in base_g.nodes(data=True):
        d = dict(data)
        d['environment_id'] = env['id']
        d['raw_asset_id'] = n
        node_id = prefix + n if not n.startswith(prefix) else n
        g.add_node(node_id, **d)
    for u, v, data in base_g.edges(data=True):
        u_id = prefix + u if not u.startswith(prefix) else u
        v_id = prefix + v if not v.startswith(prefix) else v
        g.add_edge(u_id, v_id, **data)
    return g


def block_ip(env,address,before_apply=None):
    """Add an IP to a deployment-configured WAFv2 block IP set, using its lock token."""
    import json,ipaddress
    if os.getenv('CLOUDSHIELD_ALLOW_LIVE_ACTIONS')!='true':raise ValueError('Live response disabled.')
    address=ipaddress.ip_address(address)
    protected=[ipaddress.ip_network(v.strip()) for v in os.getenv('CLOUDSHIELD_RESPONSE_PROTECTED_IPS','127.0.0.0/8,::1/128').split(',') if v.strip()]
    if any(address in network for network in protected):raise ValueError('Protected management IP cannot be blocked.')
    target=json.loads((os.getenv('CLOUDSHIELD_WAF_TARGETS') or '{}')).get(env['id'])
    if not target:raise ValueError('Configure an existing AWS WAF block IP set for this environment.')
    client=session_for(env).client('wafv2',region_name=target.get('region',env['region']),config=CONFIG)
    params={'Name':target['name'],'Scope':target['scope'],'Id':target['id']};existing=client.get_ip_set(**params)
    if existing['IPSet']['IPAddressVersion']!=('IPV4' if address.version==4 else 'IPV6'):raise ValueError('WAF IP set address family mismatch.')
    cidr=str(address)+('/32' if address.version==4 else '/128');addresses=existing['IPSet']['Addresses']
    if cidr in addresses:return {'already_applied':True,'blocked_ip':cidr}
    if before_apply:before_apply({'ip_set':params,'added_address':cidr})
    client.update_ip_set(**params,LockToken=existing['LockToken'],Addresses=addresses+[cidr])
    if cidr not in client.get_ip_set(**params)['IPSet']['Addresses']:raise ValueError('WAF update could not be verified.')
    return {'blocked_ip':cidr,'ip_set':params,'scope':'Only traffic evaluated by the Web ACL block rule referencing this IP set.'}
