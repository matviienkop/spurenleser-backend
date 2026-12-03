#!/usr/bin/env python3
"""Send synthetic firmware-format events; token is read from the environment."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
import secrets
from urllib.request import Request, urlopen

parser = argparse.ArgumentParser()
parser.add_argument('--url', default='http://127.0.0.1:18088')
parser.add_argument('--device', required=True)
args = parser.parse_args()
token = os.environ.get('TRACKER_DEVICE_TOKEN')
if not token:
    raise SystemExit('Set TRACKER_DEVICE_TOKEN to the provisioned device token')
now = datetime.now(timezone.utc)
boot = secrets.token_hex(16)
events = [{
    'v': 1, 'device': args.device, 'boot': boot, 'seq': i, 'uptime_ms': i * 10000,
    'utc': (now - timedelta(seconds=(5 - i) * 10)).strftime('%Y%m%d%H%M%S.000'),
    'source': 'gnss', 'type': 'position',
    'data': {'latitude': 50.0 + i * 0.0001, 'longitude': 20.0 + i * 0.0001, 'valid': True, 'speed_kmh': 10.0}
} for i in range(6)]
body = json.dumps({'events': events}).encode()
for attempt in range(2):
    request = Request(args.url.rstrip('/') + '/v1/telemetry', body, headers={
        'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token
    })
    with urlopen(request, timeout=20) as response:
        result = json.load(response)
    print(f'Attempt {attempt + 1}: acknowledged {len(result["accepted"])} event identities')
