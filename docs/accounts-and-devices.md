# Accounts and device lifecycle

[Backend README](../README.md)

## Google sign-in and password changes

`POST /v1/auth/google/challenge` returns `nonce`, `client_id`, and a five-minute
expiry. Supply that nonce to Android Credential Manager, then send
`{"id_token":"...","nonce":"..."}` to `POST /v1/auth/google`.
The server verifies Google's signature, audience, issuer, expiry, verified email,
and nonce. The API consumes a challenge once. First sign-in can create the account.

Google `sub` is the permanent identity. First sign-in automatically links an
existing normalized email when Google is authoritative (Gmail or verified Google
Workspace). Other Google email addresses must be unused. Linking invalidates
older sessions and preserves the user ID, devices and existing password.

`POST /v1/auth/password` takes `new_password` and optionally `current_password`.
Supply the current password unless the Google session began within the last
ten minutes. The API returns a new session and invalidates previous sessions. Passwords are 12–72 UTF-8 bytes.

Set up Google sign-in in Google Cloud.

1. Select or create a Google Cloud project and configure Google Auth Platform consent.
2. Create an Android OAuth client for package `pl.pasha.spurenleser` and the SHA-1 of
   the actual APK signing certificate. Debug and release signing need corresponding
   clients. `./gradlew signingReport` shows the debug fingerprint.
3. Create a **Web application** OAuth client in the same project. Its client ID
   is the server audience. Set `GOOGLE_CLIENT_ID` in the private Compose env file.
   The Android app uses an ID-token exchange.
4. Recreate the API with
   `docker compose --env-file /path/to/backend.env up -d --no-build api`. The
   Android app reads the client ID from the challenge endpoint.
5. Test on an Android device with Google Play services and an account.

If the client ID is missing, Google endpoints return `503 google_login_not_configured`.
Local tests use signed test tokens and mocked public keys.

## Provision and claim a device

Use the local administrative command to prepare an unowned device.

```sh
docker compose --env-file "$HOME/.config/spurenleser/secrets/backend.env" run --rm api /app/tracker-admin --device 000000000001
```

The command prints `device_id`, a `dev_` token and a one-time `claim_` code.
Install the token on the tracker and give the code to its owner through a
trusted channel. The device ID is 12 lowercase hexadecimal characters derived
from the tracker MAC address. The database stores both secrets as hashes. Provisioning an existing ID fails without replacing keys.
Run provisioning from a trusted host with access to the database.

Register and log in, then send the code to `POST /v1/devices/claim`. An atomic
update assigns the owner and consumes the code. If the response is lost, check
the device list before retrying. An unclaimed device cannot upload events.

## Rename a device

Send `{"name":"New name"}` to `POST /v1/devices/{device}/name` with the owner's
session. The API trims the name and accepts 1–100 UTF-8 bytes after trimming.
It returns 200 with the same device metadata as the device list, including
the updated name. The device ID, credentials and history stay associated with
the same tracker. Invalid names return `400 invalid_device_name`. A device
that is missing, belongs to another account or is being deleted returns
`404 device_not_found`.

## Bluetooth onboarding

1. Request `POST /v1/devices/challenge` with a user session and
   `{"device_id":"<12hex>"}`. The API returns a challenge bound to this user
   and device for five minutes.
2. Ask the prepared tracker for proof over Bluetooth. The tracker computes
   HMAC-SHA256 with SHA256(device_token) as the key. The signed message is
   `spurtrak-claim`, a newline and the challenge. The original prefix remains
   part of the device claim protocol.
3. Submit `device_id`, `challenge`, `proof`, `name` and optional E.164
   `sim_phone` to `POST /v1/devices/claim-bluetooth`.

Both endpoints apply rate limits. The API checks proof and expiry before
claiming ownership. The same owner can retry after an ambiguous response
without changing the device metadata.

To prepare a clean device, run `tracker-admin` and save its JSON outside the
checkout with mode 0600. Use the ESP-IDF Python environment to run the
[firmware NVS provisioning tool](https://github.com/matviienkop/spurenleser-firmware/blob/main/tools/prepare_cloud_nvs.py).
Keep the generated NVS seed, provisioning JSON, flash backups and token
hashes private. A stored token hash can also generate a Bluetooth claim proof.

## Commands, SMS and deletion

- Send `{"text":"STATUS"}` to `POST /v1/devices/{device}/commands` as the owner
  to queue a command. GET on the same path lists states and results. The
  read commands are `STATUS`, `LOC`, `GET CONFIG`, `GET NETWORK`,
  `GET PHONES` and `GET SETTINGS`. At 32 entries the API prunes finished
  commands. Queued commands have no automatic expiry.
- `GET /v1/device/commands/next` returns the oldest pending command, or 204.
  The device reports the result through `POST /v1/device/commands/{id}/result`
  with `{"result":"OK ..."}`. The API accepts repeat requests with an
  identical result.
- `GET /v1/devices/{device}/sms` returns up to 20 messages to the owner.
  Pass the response's `next_before` and `next_id` as `before` and `id`.
  The API groups duplicate fragments by message digest and part and decodes
  GSM7 and UCS2. Multipart radio messages appear as separately numbered
  parts. The UI can show incomplete uploads as loading and malformed or
  binary content as unsupported. Keep message bodies out of logs.
- `DELETE /v1/devices/{device}` revokes the tracker's access before purging its
  events, SMS, challenges, queued commands and metadata. The owner can retry
  failed cleanup. Deletion returns 204 and the old device token begins
  returning 401. Adding the device again requires provisioning a new token.

## Confirmed device settings

Batch `SET` supports `OWNER`, `PIN`, `PHONE2` through `PHONE5`, `BT`,
`ROAMING`, `APN`, `APN_USER`, `APN_PASS` and `SERVER`. An unsupported
parameter, including `RECORD_INTERVAL` or `SEND_INTERVAL`, rejects the entire
batch with `400 unsupported_command`. The API normalizes parameter names and
the `BT` and `ROAMING` values to uppercase. Concurrent requests for
`GET SETTINGS` reuse the queued command.

`GET /v1/devices/{device}/commands` includes the most recent confirmed
`settings`, initially null. The object contains `result`, `received_at` and
the revision for current firmware, plus `command_id` for an acknowledgement
or `snapshot` for assembled telemetry. The API records a settings
acknowledgement and its command result in one database transaction.

Firmware 0.9.0 sends `settings_part` events after changes through SMS,
Bluetooth or server commands. Each event contains a SHA-256 snapshot ID,
revision, zero-based part index, total part count and a hex-encoded chunk of
up to 48 bytes. The API assembles parts across telemetry batches and
compares the hash and revision before storing the snapshot. Invalid,
incomplete or older snapshots leave confirmed settings intact. Command
history pruning preserves confirmed settings. Device deletion removes them.

Command history and enqueue responses redact `PIN` and `APN_PASS`. The
private database keeps delivery values until the device acknowledges the
command or the owner deletes the device. Protect database backups that may
contain those values. Firmware provides only indicators for whether each
secret is set in acknowledgements and snapshots.
