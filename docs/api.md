# API and telemetry

[Backend README](../README.md)

## HTTP API

JSON requests use `Content-Type: application/json`. Authenticated requests use
`Authorization: Bearer <token>`. User tokens start with `usr_` and device
tokens start with `dev_`. The database stores these random secrets as
SHA-256 hashes. The API checks the 24-hour session expiry on each request. Passwords use bcrypt cost 12 and must be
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
| `POST /v1/devices/{id}/name` | Owner | `{ "name": "..." }` returns updated device metadata |
| `POST /v1/telemetry` | Device | `{ "events": [...] }` → `accepted` event IDs |
| `GET /v1/devices/{id}/position` | Owner | Latest valid position by event time, 404 if absent |
| `GET /v1/devices/{id}/history` | Owner | Position events and `next_cursor` |
| `POST /v1/auth/google/challenge`, `POST /v1/auth/google` | None | Google challenge and ID-token exchange |
| `POST /v1/auth/password` | User | Changes password and replaces existing sessions |
| `POST /v1/devices/challenge`, `POST /v1/devices/claim-bluetooth` | User | Bluetooth claim challenge and proof |
| `DELETE /v1/devices/{id}` | Owner | Revokes the device and purges its data |
| `GET /v1/devices/{id}/battery` | Owner | Latest battery telemetry |
| `GET /v1/devices/{id}/diagnostics?limit=100` | Owner | Recent device diagnostics |
| `GET /v1/devices/{id}/sms` | Owner | Received SMS, with pagination |
| `GET /v1/devices/{id}/commands`, `POST /v1/devices/{id}/commands` | Owner | Reads commands and confirmed settings, or queues a command |
| `GET /v1/device/commands/next` | Device | Oldest queued command, or 204 |
| `POST /v1/device/commands/{id}/result` | Device | Command acknowledgement |
| `POST /v1/device/firmware/check` | Device | OTA manifest, or 204 |
| `GET /v1/device/firmware/{sha256}/image` | Device | OTA application binary |

History requires RFC3339 `from` and `to` (inclusive/exclusive), with a maximum
31-day range. `limit` defaults to 500, maximum 1000. Pass `next_cursor` as
`cursor` and keep the original range for subsequent pages. Ordering is
`recorded_at, boot, seq`, with keyset pagination. History reflects current data on each
request. Re-read the affected time range when backfilled events fall before
an already-read cursor. Unknown and foreign devices both return 404.

MongoDB tracks up to 30 authentication attempts per client IP and 10 per
normalized email in each five-minute window. Claims allow 20 attempts per user
per window. With `TRUSTED_PROXY_IP` set, only that proxy can provide the
client IP. Each API process permits four concurrent password hashes and
returns 503 when all slots are occupied.

## Firmware event contract

The request carries the firmware journal fields.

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
millisecond precision. The API rejects points more than five minutes in the future.
The original canonical event content is fingerprinted before normalization.
Additional telemetry goes in `data` (up to 8 KiB). Batches contain 1–100
events and fit within 256 KiB. Sequence and uptime use nonnegative signed 64-bit values.

The unique event identity is `(device, boot, seq)`, stored as `_id`. Repeating
identical data returns the same acknowledgement. Reusing an identity with
different content returns 409. Object key order and JSON whitespace do not
affect comparison. Timestamp strings must stay identical on retry. The API
validates all events before writing. Storage uses ordered bulk upserts in a
transaction, journaled majority write concern and majority reads. An identity conflict rolls back the batch.
Retry transient failures and uncertain commit responses with the same event identities.
A 409 requires investigating the conflicting event.

`accepted` lists the exact event IDs the API acknowledged. The API queries the
latest position from the indexed event journal and orders historical uploads
by event time.

## Battery telemetry

`GET /v1/devices/{device}/battery` returns the latest battery event for the owner
(404 if absent or not owned). It exposes `battery_mv`, `battery_percent` (-1 when unknown), `cycle_seconds`, `fix`,
`recorded_at` and `received_at`. Battery
events without a GPS fix or UTC are stored and deduplicated by the existing
telemetry identity. Positions also retain these fields in their data object.

## Device diagnostics

`GET /v1/devices/{device}/diagnostics?limit=100` returns an `events` array with recent
`boot`, `diagnostics`, `power_change`, `upload_status` and `modem_recovery`
events for the owner. The API orders events by receive time, newest first.
The limit accepts 1 through 100 and defaults to 100. Firmware 0.9.0 can report
reset reasons, GNSS search duration, modem errors and queue size.

Claiming, commands and settings are covered in [accounts and devices](accounts-and-devices.md).
Firmware endpoints are covered in [the OTA API guide](../firmware/README.md#device-api).
