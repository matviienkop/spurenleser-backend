# Spurtrak backend prototype

[Project board](https://github.com/users/matviienkop/projects/2)

Part of [Spurtrak](https://github.com/matviienkop/spurtrak). See the project repository for architecture, hardware and links to the other components.

Java 25 / Spring Boot 4.2 HTTP API and MongoDB regular collections. A user owns any number of devices;
each device has one owner. Ownership is enforced on the server for every device
read. Device credentials authorize ingestion and command polling/results for that device. The API has
no in-memory sessions, so multiple API processes can share the database.

## Local startup

Requires Docker with Compose. From this directory:

```sh
python3 scripts/init_env.py
sudo chown 999:999 "$HOME/.config/spurtrak/secrets/mongo-keyfile"
docker compose --env-file "$HOME/.config/spurtrak/secrets/backend.env" up -d mongo
docker compose --env-file "$HOME/.config/spurtrak/secrets/backend.env" exec mongo mongosh --quiet --eval 'db.getSiblingDB("admin").auth(process.env.MONGO_INITDB_ROOT_USERNAME,process.env.MONGO_INITDB_ROOT_PASSWORD); rs.initiate({_id:"rs0",members:[{_id:0,host:"mongo:27017"}]})'
docker compose --env-file "$HOME/.config/spurtrak/secrets/backend.env" up --build -d api
curl http://127.0.0.1:18088/readyz
```

The API binds to localhost port 18088. MongoDB has no published host port and
uses a separate application user restricted to the `tracker` database. Local credentials
are created outside the checkout at `~/.config/spurtrak/secrets/backend.env` with
mode 0600. Set `SPURTRAK_BACKEND_ENV_FILE` when generating to override that path;
pass the same external file with `docker compose --env-file` for every local command.
Keep it alongside private backups; replacing it does not rotate existing MongoDB users.
The named MongoDB volume persists across container restarts. Do not remove it
to resolve startup problems.

This is a local prototype. External publication requires HTTPS at the reverse
proxy and an agreed registration/access policy. Email verification, password
reset, sharing, ownership transfer, device credential rotation and production backup automation are not implemented. Android 0.10.1 and firmware 0.5.0 use this API.

## Provision and claim a device

Prepare an unowned device using a local administrative command:

```sh
docker compose --env-file "$HOME/.config/spurtrak/secrets/backend.env" run --rm api /app/tracker-admin --device 000000000001
```

It prints `device_id`, a `dev_` token and a one-time `claim_` code. Treat the
output as credentials: the device token goes to the tracker, the claim code to
its owner through a trusted channel. The ID is the firmware's lowercase 12-digit
MAC-derived journal identity, not a proof of ownership. The database stores only
token/code hashes. Provisioning an existing ID fails without replacing keys.
There is deliberately no public provisioning endpoint.

Register and log in through the API, then submit the claim code. Claiming is an
atomic conditional update; two users cannot both claim a device. A successful
claim consumes the code. If its response is lost, check the device list before
retrying. An unclaimed device cannot upload events.

## API

JSON requests use `Content-Type: application/json`. Authenticated requests use
`Authorization: Bearer <token>`. User tokens start with `usr_`; device tokens
start with `dev_`. Tokens are opaque random secrets, stored as SHA-256 hashes.
User sessions expire after 24 hours; expiry is checked during authorization,
independently of MongoDB TTL cleanup. Passwords use bcrypt cost 12 and must be
12–72 bytes. Email addresses are normalized to lowercase.

| Method and path | Credentials | Request/result |
|---|---|---|
| `GET /healthz` | None | Process liveness |
| `GET /readyz` | None | Database connectivity |
| `POST /v1/auth/register` | None | `{ "email": "...", "password": "..." }` → `user_id` |
| `POST /v1/auth/login` | None | Same body → `access_token`, `expires_at`, `user_id` |
| `POST /v1/auth/logout` | User | Revokes this session, 204 |
| `GET /v1/devices?after=...` | User | Own devices, up to 100; `next_cursor` goes into `after` |
| `POST /v1/devices/claim` | User | `{ "device_id": "...", "claim_code": "...", "name": "..." }` |
| `POST /v1/telemetry` | Device | `{ "events": [...] }` → `accepted` event IDs |
| `GET /v1/devices/{id}/position` | Owner | Latest valid position by event time, 404 if absent |
| `GET /v1/devices/{id}/history` | Owner | Position events and `next_cursor` |

History requires RFC3339 `from` and `to` (inclusive/exclusive), with a maximum
31-day range. `limit` defaults to 500, maximum 1000. Pass `next_cursor` as
`cursor` and keep the original range for subsequent pages. Ordering is
`recorded_at, boot, seq`, with keyset pagination. History is a live view, not a
snapshot: data backfilled before an already-read cursor requires re-reading
the affected time range. Unknown and foreign devices both return 404.

Authentication attempts are limited in MongoDB using five-minute windows:
30 per direct peer IP, 10 per normalized email. Claims allow 20 attempts per
user/window. No untrusted forwarded-IP header is accepted. Behind a reverse
proxy, IP limits consequently apply to the proxy peer; configure a trusted
proxy/rate-limit policy before publishing. Four concurrent password hashes per
API process bound CPU usage; saturation returns 503. These are prototype limits,
not a completed abuse-prevention system.

## Firmware event contract

The body carries existing journal records without renaming fields:

```json
{
  "events": [{
    "v": 1,
    "device": "000000000001",
    "boot": "0123456789abcdef0123456789abcdef",
    "seq": 1,
    "uptime_ms": 10000,
    "utc": "20261203123456.000",
    "source": "gnss",
    "type": "position",
    "data": {"latitude": 50.0, "longitude": 20.0, "speed_kmh": 12.5, "valid": true}
  }]
}
```

Coordinates above are synthetic. UTC accepts the modem's compact format and
RFC3339. It is nullable for non-position events, such as boot records. Position
events require valid coordinates and time. Timestamps are stored in UTC at
millisecond precision; points more than five minutes in the future are rejected.
The original canonical event content is fingerprinted before normalization.
Additional telemetry goes in `data` (up to 8 KiB); batches contain 1–100 events
and fit within 256 KiB. Sequence and uptime use nonnegative signed 64-bit values.

The unique event identity is `(device, boot, seq)`, stored as `_id`. Repeating
identical data returns the same acknowledgement. Reusing an identity with
different content returns 409. Object key order and JSON whitespace do not
affect comparison; rewriting timestamp strings does. All events are validated
before writes start. Storage uses ordered bulk upserts inside a transaction, journaled majority
write concern and majority reads. Conflicts roll back the batch; failed or uncertain
commit responses are safely retried using the same event identities. Retry transient errors with the same event identities; investigate
409 conflicts rather than discarding or rewriting events.

`accepted` enumerates exactly the identities acknowledged, not a highest
sequence cursor. A client must not infer that missing lower sequences exist.
The latest position is queried from the indexed event journal, avoiding a
second write that could diverge after a crash. Historical uploads cannot move
the current position backwards. The single-member replica set does not provide machine-level redundancy; additional replicas and backups remain necessary for production durability.

## Synthetic uploader

After claiming the synthetic device, set its provisioned token without putting
it into shell history:

```sh
read -rs TRACKER_DEVICE_TOKEN
export TRACKER_DEVICE_TOKEN
python3 scripts/simulate.py --device 000000000001
unset TRACKER_DEVICE_TOKEN
```

The script sends six synthetic points, then repeats the same batch to exercise
idempotency. It does not configure or communicate with a physical tracker.

## Development and validation

Requires JDK 25 and system Maven 3.9+. Dependencies and checks are configured in `pom.xml`.

```sh
mvn test
mvn checkstyle:check
mvn pmd:check
mvn -DskipTests package
```

Integration tests require a disposable MongoDB replica set reachable by the test process:

```sh
docker run -d --name spurtrak-test-mongo --tmpfs /data/db --tmpfs /data/configdb -p 127.0.0.1:27129:27017 mongo:7 --replSet rs0 --bind_ip_all
# Once mongosh can connect:
docker exec spurtrak-test-mongo mongosh --quiet --eval 'rs.initiate({_id:"rs0",members:[{_id:0,host:"localhost:27017"}]})'
TRACKER_TEST_MONGO_URI='mongodb://127.0.0.1:27129/?replicaSet=rs0&directConnection=true' mvn test
docker stop spurtrak-test-mongo
docker rm spurtrak-test-mongo
```

The integration test creates a random `tracker_java_contract_...` database and drops only
that database on completion. Never point it at a shared production deployment.
Without the environment variable, MongoDB integration tests are explicitly
skipped. The tests cover separate users, ownership claims, credential separation,
duplicate/conflicting/concurrent uploads, offline backfill, history pagination,
session persistence, expiry and logout.

For host execution, `MONGO_URI` defaults to `mongodb://127.0.0.1:27128`,
`MONGO_DATABASE` to `tracker`, and `HTTP_ADDR` to `127.0.0.1:18088`.
Compose supplies its own private database URI. Run the packaged service with
`java -jar target/tracker-backend-1.0.0-SNAPSHOT.jar`. The container runs as UID
10001 with a 384 MiB heap and a 768 MiB total memory limit in Compose.

The Java implementation reads the existing MongoDB collections, BSON password
hashes, sessions, device credentials and event fingerprints. No database reset,
reprovisioning or Android/firmware update is required for this migration. Java now
provides the complete backend; Docker, Compose and CI use the Spring Boot application.
The obsolete Go implementation has been removed. Keep the previous container image
for application rollback against the same database. Roll back the API image only,
without restoring an older database or removing MongoDB storage.

No sharding, streaming platform or analytical database is configured. The
prototype establishes API ownership and event semantics; it does not claim a
tested production device capacity. A future MongoDB shard key must be designed
together with unique event enforcement, not added blindly to this schema.

## Google sign-in and password changes

`POST /v1/auth/google/challenge` returns `nonce`, `client_id`, and a five-minute
expiry. Supply that nonce to Android Credential Manager, then send
`{"id_token":"...","nonce":"..."}` to `POST /v1/auth/google`.
The server verifies Google's signature, audience, issuer, expiry, verified email,
and nonce. A challenge is consumed once. No separate registration is required.

Google `sub` is the permanent identity. First sign-in automatically links an
existing normalized email when Google is authoritative (Gmail or verified Google
Workspace). Other Google email addresses can create new accounts, but cannot take
over an existing email without separate verification. Linked accounts retain their
user ID, devices and password. First linking invalidates older sessions; the old
password remains usable until the owner changes it, as requested.

`POST /v1/auth/password` takes `new_password` and optionally `current_password`.
A Google session issued within the last ten minutes can change the password without
the old one. Otherwise the current password is required. The response is a new
session; every previous session is invalidated. Passwords are 12–72 UTF-8 bytes.

Configure Google Cloud separately:

1. Create/select a Google Cloud project and configure Google Auth Platform consent.
2. Create an Android OAuth client for package `pl.pasha.tracker` and the SHA-1 of
   the actual APK signing certificate. Debug and release signing need corresponding
   clients. `./gradlew signingReport` shows the debug fingerprint.
3. Create a **Web application** OAuth client in the same project. Its client ID
   is the server audience. Put it in `GOOGLE_CLIENT_ID` in the backend `.env`.
   No client secret is needed for this ID-token exchange and no browser redirect
   URI is used by this native Android flow.
4. Recreate API with `docker compose up -d --no-build api`. The Android app obtains
   this public client ID from the challenge endpoint; no APK rebuild is needed.
5. Test on an Android device with Google Play services and an account. Basic
   Sign in with Google does not require the testing allowlist; additional scopes
   would require a separate access/verification review.

Until configured, Google endpoints return `503 google_login_not_configured`.
Cryptographic/integration tests use signed test tokens and mocked public keys;
this does not replace a real Google/device acceptance test.

## Homelab deployment

- URL: `https://tracker.pmat.pp.ua`, readiness: `/readyz`.
- Proxmox `192.168.1.15`, unprivileged CT **106**, hostname `tracker-backend`.
- 2 vCPU, 2048 MiB RAM, 16 GiB disk on `local-lvm`, automatic boot.
- Guest DHCP reservation `192.168.1.195`, MAC **BC:24:11:B1:14:31**,
  saved in UniFi UDM Pro Max. Caddy targets this address.
- Runtime files: `/opt/tracker` symlinked to `/srv/tracker/deployment` in CT106.
  Secrets: `/srv/tracker/secrets/backend.env` (0600, directory 0700), outside deployment;
  deployment `.env` is a relative symlink for Compose compatibility. Credentials were
  generated on the guest independently from the local development stack.
- Docker Compose runs API plus MongoDB with host-backed bind mounts; MongoDB has
  no published host port. API binds only the guest LAN address on port 18088.
- Caddy in CT103 (`192.168.1.16`) terminates public TLS and proxies to the API.
  `deploy/tracker.caddy` is the site block. The previous full config is saved as
  `/etc/caddy/Caddyfile.before-tracker-20261203` in CT103.
- NIC.UA DNS A record `tracker -> 193.93.205.19`, TTL 3600. Existing records retained.
- `TRUSTED_PROXY_IP=192.168.1.16` permits only that peer to supply the client IP
  through `X-Tracker-Client-IP`, which Caddy overwrites. Other peers cannot spoof
  authentication rate-limit identity with forwarding headers.

Operate through Proxmox:

```sh
ssh -F /dev/null root@192.168.1.15 \
  'pct exec 106 -- bash -c "cd /opt/tracker && docker compose ps"'
```

Updates: build `tracker-api:local`, transfer with `docker save | ssh ...
'pct exec 106 -- docker load'`, copy changed compose/support files without `.env`,
then `docker compose up -d --no-build --no-deps api` inside `/opt/tracker`.
Never run `down -v` on the deployed stack. Prototype uses a single MongoDB instance;
automated backups, redundant replication and load testing remain future work.


### Persistent host storage (2026-12-03)

The host owns ZFS dataset `FireCudaStorage/tracker`, mounted at
`/FireCudaStorage/tracker`. It is an **unmanaged bind mount**, not a Proxmox guest
volume; destroying CT106 does not destroy this dataset. CT106 mounts it at
`/srv/tracker` through `mp0`.

- `mongo/`: complete MongoDB database files (`/data/db`).
- `mongo-config/`: MongoDB service directory (`/data/configdb`).
- `deployment/`: Compose, automatic `compose.override.yaml`, source/support files,
  and a `.env` symlink to `../secrets/backend.env`. `/opt/tracker` is a symlink to this directory.
- `tracker-api-image.tar`: saved API image for recovery without a registry.
  Refresh this archive after deploying a new image.
- `lxc.conf`: guest configuration reference; preserve network MAC for DHCP.
- `mongo-source.sha256`: file-level verification of the initial offline copy.

`deploy/compose.homelab.yaml` is installed as `compose.override.yaml` on the guest.
Its bind mounts have `create_host_path: false`; a missing data directory must not
silently initialize an empty database. `deploy/docker-storage.conf` is installed
as `/etc/systemd/system/docker.service.d/tracker-storage.conf`; Docker starts only
when `/srv/tracker` is a mount point.

Recovery after recreating LXC (do not delete/recreate the ZFS dataset):

1. Stop the old guest before mounting the data read-write in another one. Never
   run two mongod processes against the same files.
2. Recreate an **unprivileged** Ubuntu guest with nesting/keyctl and the default
   UID/GID mapping (container IDs map to host IDs starting at 100000).
3. On Proxmox attach storage: `pct set <CTID> -mp0 /FireCudaStorage/tracker,mp=/srv/tracker`.
   Reuse the saved network MAC when replacing the guest so its reserved IP remains.
4. Install Docker/Compose. Verify `mountpoint /srv/tracker` and existing files
   `/srv/tracker/mongo/WiredTiger` and `/srv/tracker/secrets/backend.env`
   (including the deployment `.env` symlink).
5. Create `/opt/tracker -> /srv/tracker/deployment`, install the Docker systemd
   drop-in above, and run `systemctl daemon-reload`.
6. `docker load -i /srv/tracker/tracker-api-image.tar`; then from `/opt/tracker`
   run `docker compose up -d --no-build --wait`. Keep the existing `.env`.
7. Verify HTTPS `/readyz` and authenticated history access.

The initial offline migration snapshot is
`FireCudaStorage/tracker@initial-migration-20261203`. Original Docker named volume
and `/opt/tracker.before-host-storage` remain only as migration rollback copies;
they are **stale** after new writes. Do not start the old database in parallel.

This protects against container replacement, not physical disk failure. Proxmox
`vzdump` does not include bind-mounted contents: back up this dataset separately.
No automatic off-host backup has been configured.


### Configured Google project

Google OAuth is enabled on the homelab backend (2026-12-03):

- Project: `pmat-tracker-2026` (Tracker).
- Server client: `Tracker backend`, Web application.
  Client ID: `719451092951-37dm3ratt8knlmesm7unkh4g31jup400.apps.googleusercontent.com`.
- Legacy Android client: `Tracker Android debug`, package `pl.pasha.tracker`.
  Client ID: `719451092951-smdo27qd09m184ps7sq7f1ruqoh7bvi9.apps.googleusercontent.com`.
- Registered debug SHA-1: `03:AB:4C:53:14:FD:73:CB:16:1B:D1:A1:4E:09:E3:7A:A6:4E:F5:2E`.
- Server ID is saved in the persistent deployment `.env`; no client secret is used.
- External/Testing branding. Basic Sign in with Google is exempt from the testing
  allowlist requirement; see [Google audience documentation](https://support.google.com/cloud/answer/15549945?hl=en).
- A future release APK with another signing key needs its own Android OAuth client.

Verified: live HTTPS challenge returns the correct audience and one-time nonce;
invalid ID tokens are rejected with401. Real Google account sign-in was verified
on Android for Spurtrak on 2026-12-03: the system account chooser completed and
the backend authenticated the session, opening the device dashboard.


Spurtrak rename (2026-12-03): Android client `Spurtrak Android debug`, package
`pl.pasha.spurtrak`, same debug SHA-1. Client ID:
`719451092951-0g4tld18ol6iohml3ffu5ab7m68qllva.apps.googleusercontent.com`. Google consent-screen branding is now Spurtrak.
The backend web audience remains unchanged; no deployment or secret change needed.


## Bluetooth onboarding

- `POST /v1/devices/challenge` (user session): `{ "device_id": "<12hex>" }`,
  returns a random `challenge` bound to this user/device for five minutes.
- `POST /v1/devices/claim-bluetooth` (user session): `device_id`, `challenge`,
  `proof`, `name`, and optional E.164 `sim_phone`.
- Proof is HMAC-SHA256 keyed by SHA256(device_token) over
  `spurtrak-claim` + newline + challenge; the prepared tracker signs over BLE.
  The device token and its stored hash remain private. Tokens are unique per unit.
- Ownership is claimed atomically. Another account cannot claim an owned device;
  the same owner can retry after an ambiguous response without changing metadata.
  Expired or other-user challenges and incorrect proofs are rejected; endpoints
  are rate limited. Challenges expire via explicit checks plus a TTL index.
- Factory preparation still uses tracker-admin. Save its JSON outside checkouts
  with mode0600, then use [`tools/prepare_cloud_nvs.py` in the firmware repository](https://github.com/matviienkop/spurtrak-firmware/blob/main/tools/prepare_cloud_nvs.py) with the
  ESP-IDF Python environment to generate an external NVS seed for a clean device.
  The Android user does not need the legacy claim code. Never publish generated
  NVS, device JSON, firmware flash backups, or the database token hashes.

## Device exchange, SMS and deletion

MongoDB must run as replica set `rs0` (one member in the current homelab). This enables transactions; it does not provide high availability. Keep the keyfile outside the checkout, mode 0400 and owner 999. Homelab data remains on `/srv/tracker/mongo` and `/srv/tracker/mongo-config`; conversion preserves existing data. Back up before converting an existing standalone deployment. Never remove its volumes to initialize replication.

- `POST /v1/devices/{device}/commands` with user bearer and `{"text":"STATUS"}` queues an owner command; GET on the same path lists states/results. Supported reads: STATUS, LOC, GET CONFIG, GET NETWORK, GET PHONES and GET SETTINGS. Setting writes exclude RECORD_INTERVAL and SEND_INTERVAL. Up to 32 entries are kept; completed history is pruned when full, pending commands are never evicted.
- `GET /v1/device/commands/next` uses the device bearer and returns the oldest pending command, or 204. `POST /v1/device/commands/{id}/result` with `{"result":"OK ..."}` acknowledges it. Repeated identical acknowledgements are accepted. Delivery is polled, not instant push. Queued commands have no automatic expiry in this prototype.
- `GET /v1/devices/{device}/sms` uses the owner session and returns 20 messages with `next_before`/`next_id` pagination. Supply these as `before`/`id`. Incoming non-command PDU fragments are durable events; duplicate fragments are grouped by message digest/part. GSM7/UCS2, including Unicode, are decoded. Radio multipart messages are shown as separate numbered parts. Incomplete uploads remain visible as loading; malformed/binary content is marked unsupported.
- `DELETE /v1/devices/{device}` requires the owner session. It revokes ingestion and command access before purging events, SMS, challenges, queued commands and metadata. Ingest and challenge transactions write the device document, preventing in-flight requests from resurrecting data after revocation. Failed cleanup can be retried by the owner. Deletion returns 204; future requests with the old device token return 401. Re-adding requires fresh administrative device provisioning and installation of a new key.

The API never returns the stored device-token hash: it is also a Bluetooth claim capability. Actual incoming SMS contain private information; avoid payload logging and keep backups private.

## Confirmed device settings

The command channel now accepts GET SETTINGS / GET PHONES and validated batch SET for OWNER, PIN, PHONE2–5, BT, ROAMING, APN, APN_USER, APN_PASS and SERVER. Parameter names are normalized; values retain case. BLE key operations remain excluded. Concurrent queued GET SETTINGS requests are coalesced per device.

GET `/v1/devices/{device}/commands` also returns `settings: {result, received_at, command_id}` (null before the first full response). It is updated atomically with the matching command acknowledgement, only for a complete `OK settings=1 ...` response. Replaying an older acknowledgement cannot replace a newer snapshot. Snapshots survive bounded command-history pruning and disappear with device deletion.

User-facing command history redacts PIN/APN_PASS, including enqueue responses. The device alone receives the unredacted queued command. Sensitive values are removed from the stored command text when its result is acknowledged; the result and snapshot contain only secret-presence flags. Pending commands necessarily retain their delivery values in the private database and its backups until delivered or the device is deleted.

## Battery telemetry and automatic intervals

GET /v1/devices/{device}/battery returns the latest battery event for the owner
(404 if absent or not owned). It exposes battery_mv, battery_percent (-1 when
unknown), cycle_seconds and fix, with recorded_at/received_at timestamps. Battery
events without a GPS fix or UTC are stored and deduplicated by the existing
telemetry identity. Positions also retain these fields in their data object.

The API rejects RECORD_INTERVAL and SEND_INTERVAL writes, including mixed SET
batches, with 400 unsupported_command. Obsolete queued commands are marked failed
when the device polls and are not delivered to older firmware. Other settings
and ownership checks remain in force. The fixed threshold and periods are firmware
policy, not server-configurable parameters.


## Firmware releases

`POST /v1/device/firmware/check` uses the device bearer and reports board_id,
chip, layout_id, project_name, version, numeric release, external_power,
battery_percent and optional failed_release. The first report binds the device's
hardware identity; later reports cannot silently change it. The API offers only
a higher compatible release, excluding a known failed release. Updates require
external power or battery_percent > 70. No offer returns 204.

A successful check returns release metadata and a same-origin download_path.
`GET /v1/device/firmware/{sha256}/image` requires the same device authentication
and matching reported hardware. The server verifies artifact length and SHA-256.
Invalid catalogs fail closed. There is no public artifact upload endpoint.

`FIRMWARE_DIRECTORY` points to a read-only artifact directory. Compose mounts
`firmware-data` at `/firmware`; the homelab override uses the persistent host path
`/srv/tracker/firmware`. A missing catalog is an empty release list. Publish through
`scripts/publish_firmware.py`; see `firmware/README.md` for the board registry,
embedded identity checks and immutable artifact format. Add a new board explicitly
and build its own matching firmware rather than relabelling an existing binary.

The embedded Tomcat socket timeout is 600 seconds so firmware downloads can
continue through slow cellular connections. The 60-second keep-alive timeout
still applies between requests; the device separately bounds each OTA transfer.
