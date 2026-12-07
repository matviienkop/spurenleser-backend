#!/usr/bin/env python3
import base64
import os
from pathlib import Path
import secrets

configured_path = os.environ.get('SPURENLESER_BACKEND_ENV_FILE') or os.environ.get('SPURTRAK_BACKEND_ENV_FILE')
legacy_path = Path.home() / '.config/spurtrak/secrets/backend.env'
default_path = Path.home() / '.config/spurenleser/secrets/backend.env'
path = Path(configured_path).expanduser() if configured_path else default_path
if not configured_path and not default_path.exists() and legacy_path.exists():
    path = legacy_path
path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
try:
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
except FileExistsError:
    raise SystemExit(f'{path} already exists; credentials were not changed')
keyfile = path.parent / 'mongo-keyfile'
if not keyfile.exists():
    keyfd = os.open(keyfile, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o400)
    with os.fdopen(keyfd, 'wb') as key:
        key.write(base64.b64encode(secrets.token_bytes(756)) + b'\n')
with os.fdopen(fd, 'w') as stream:
    stream.write(f'MONGO_ROOT_PASSWORD={secrets.token_hex(32)}\n')
    stream.write(f'MONGO_APP_PASSWORD={secrets.token_hex(32)}\n')
    stream.write(f'MONGO_KEYFILE={keyfile}\n')
print(f'Created {path} with private local credentials (0600)')

print(f'Before starting MongoDB, set key ownership: sudo chown 999:999 {keyfile}')
