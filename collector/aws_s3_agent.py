"""Read a CloudTrail or default VPC Flow Logs S3 prefix into authenticated ingestion."""
import argparse
import gzip
import hashlib
import ipaddress
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agents.endpoint_agent import Agent


def cloudtrail(raw):
    identity = raw.get('userIdentity') or {}
    response = raw.get('responseElements') or {}
    failure = raw.get('errorCode') or response.get('ConsoleLogin') == 'Failure'
    event = {
        'id': raw['eventID'], 'timestamp': raw['eventTime'],
        'event': {'dataset': 'cloudtrail', 'action': raw['eventName'],
                  'outcome': 'failure' if failure else 'success'},
        'user': {'name': identity.get('userName') or identity.get('arn') or 'unknown'},
        'cloud': {'provider': 'aws', 'region': raw.get('awsRegion')},
        'aws': {'policy_arn': (raw.get('requestParameters') or {}).get('policyArn')},
        'raw_payload': raw,
    }
    try:
        event['source'] = {'ip': str(ipaddress.ip_address(raw.get('sourceIPAddress')))}
    except ValueError:
        pass
    resources = raw.get('resources') or []
    if resources and resources[0].get('ARN'):
        event['asset_id'] = resources[0]['ARN']
    return event


def flow(line):
    _, account, interface, src, dst, sport, dport, protocol, packets, size, _, end, action, status = line.split()
    if status != 'OK':
        return None
    accepted = action == 'ACCEPT'
    return {
        'id': hashlib.sha256(line.encode()).hexdigest(),
        'timestamp': datetime.fromtimestamp(int(end), timezone.utc).isoformat(),
        'event': {'dataset': 'vpc_flow', 'action': 'network_accept' if accepted else 'network_reject',
                  'outcome': 'success' if accepted else 'failure'},
        'source': {'ip': str(ipaddress.ip_address(src)), 'port': int(sport)},
        'destination': {'ip': str(ipaddress.ip_address(dst)), 'port': int(dport)},
        'network': {'bytes': int(size), 'packets': int(packets), 'iana_number': protocol},
        'cloud': {'provider': 'aws', 'account': {'id': account}},
        'aws': {'network_interface': interface}, 'message': line,
    }


def poll(config, agent, s3):
    for page in s3.get_paginator('list_objects_v2').paginate(Bucket=config['bucket'], Prefix=config['prefix']):
        for item in page.get('Contents', []):
            key = item['Key']
            suffixes = ('.json', '.json.gz') if config['dataset'] == 'cloudtrail' else ('.log', '.log.gz', '.txt', '.txt.gz')
            if not key.endswith(suffixes):
                continue
            cursor = 's3:' + hashlib.sha256((key + item['ETag']).encode()).hexdigest()
            if agent.cursor(cursor):
                continue
            with s3.get_object(Bucket=config['bucket'], Key=key, IfMatch=item['ETag'])['Body'] as body:
                stream = gzip.GzipFile(fileobj=body) if key.endswith('.gz') else body
                raw = stream.read(50 * 1024 * 1024 + 1)
            if len(raw) > 50 * 1024 * 1024:
                raise ValueError('Expanded log object exceeds 50 MiB.')
            if config['dataset'] == 'cloudtrail':
                rows = (cloudtrail(record) for record in json.loads(raw)['Records'])
            else:
                rows = (flow(line) for line in raw.decode().splitlines() if line.strip() and not line.startswith('version '))
            batch = []
            for row in rows:
                if row:
                    batch.append(row)
                if len(batch) == 20:
                    agent.enqueue(cursor, batch, None)
                    agent.flush()
                    batch.clear()
            agent.enqueue(cursor, batch, None)
            while agent.db.execute('SELECT 1 FROM pending LIMIT 1').fetchone():
                agent.flush()
            agent.enqueue(cursor, [], 'complete')


def main():
    import boto3
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config')
    parser.add_argument('--once', action='store_true')
    args = parser.parse_args()
    path = Path(args.config).resolve()
    config = json.loads(path.read_text())
    if config['dataset'] not in ('cloudtrail', 'vpc_flow'):
        parser.error('Choose cloudtrail or vpc_flow.')
    os.chdir(path.parent)
    agent = Agent(config)
    s3 = boto3.client('s3', region_name=config.get('region'))
    while True:
        poll(config, agent, s3)
        if args.once:
            break
        time.sleep(max(5, config.get('interval', 30)))


if __name__ == '__main__':
    main()
