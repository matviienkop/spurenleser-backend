# OTA release publication

[Backend README](../README.md)

The publisher requires Python 3, OpenSSL and an ESP-IDF application binary.
[The board registry](boards.json) lists the supported hardware revisions and
their chip, partition layout and ESP-IDF project names. Add a profile and use
its matching firmware project when introducing a board. See the [firmware build
instructions](https://github.com/matviienkop/spurenleser-firmware).

## Publish a release

From the backend repository root, run the publisher with the application
`.bin` for the target board. The command below uses release 900 as an example.
Choose a release number greater than every existing release for that board.

```sh
python3 scripts/publish_firmware.py \
  --image /absolute/path/to/application.bin \
  --board-id lilygo_t_sim7000g_20200415 \
  --chip esp32 \
  --layout-id tracker_ota_v1 \
  --project-name spurtrak_tsim7000g_20200415 \
  --version 0.9.0 \
  --release 900 \
  --signing-key /path/to/ota-signing-p256.pem \
  --directory /absolute/path/to/firmware-directory
```

The version and project must match the ESP-IDF application descriptor. The
custom 108-byte descriptor that follows it must contain `SPUROTA1`, the board
ID, chip, layout ID and uint32 release. The publisher checks ESP32 segment
bounds, the image checksum, and the appended SHA-256 if present. The
`tracker_ota_v1` layout has a 3 MiB application limit. Merged images and images
with appended ESP secure-boot signature blocks fail validation.

The publisher writes an immutable `<sha256>.bin` and replaces `catalog.json`
atomically under an exclusive directory lock. A retry can reuse a matching
binary left by an interrupted publication. A completed publication rejects
the same release number on retry. Let the publisher manage the catalog and
mount its directory read-only in the API container.

## Detached signatures

The publisher signs the entire application binary with ECDSA P-256 and
SHA-256. It prints the public catalog entry as JSON, including
`signature_algorithm=ecdsa-p256-sha256`, `key_id=spurtrak-ota-p256-v1` and
`signature`. The signature is a 128-character lowercase hexadecimal encoding
of the fixed-width `r || s` values.

Keep the private key outside the repository and off the serving host. It must
match [the pinned public key](ota-signing-public.pem) and have no group or other
access. For separate signing and publication hosts, run the command above with
a local staging directory on the signing host. Move the unchanged image and its
public `signature` to the publishing host and use `--signature` in place of
`--signing-key`. The publishing host verifies the detached signature against
the pinned public key before writing the release.

Deploy the updated API before publishing a catalog with signature fields.
Existing unsigned catalog rows through release 800 remain readable by the API
for migration. Firmware 0.9.0 and later require a signed offer. Use USB to
install the initial trusted firmware on a 0.8.0 board. This software OTA
verification does not change ESP secure boot or eFuses.

## Device API

`POST /v1/device/firmware/check` requires the device bearer token and accepts
`board_id`, `chip`, `layout_id`, `project_name`, `version`, `release`,
`external_power`, `battery_percent` and optional `failed_release`. The first
report binds the hardware identity to the device. The API offers the highest
compatible release above the reported release, excluding `failed_release`.
The device needs external power or battery above 70%. With no eligible offer,
the API returns 204.

When an offer exists, the API returns the catalog fields and a same-origin
`download_path`. `GET /v1/device/firmware/{sha256}/image` requires the device
bearer and rechecks eligibility using the last report. Before advertising or
serving an image, the API checks its length, SHA-256 and any signature. The
firmware verifies the signed digest before download and checks the downloaded
bytes and their embedded identity before choosing the OTA boot partition.

Set `FIRMWARE_DIRECTORY` to the catalog directory when running the API
directly. Compose mounts it at `/firmware`. The homelab override uses
`/srv/tracker/firmware` on the host. A missing catalog provides no offers and an
invalid catalog causes a 503. Tomcat permits a 600-second socket timeout and a
60-second keep-alive timeout. The firmware limits its own transfer duration.

## Validate the publisher

Run the Python tests from the backend repository root.

```sh
python3 -m unittest discover -s scripts -p 'test_publish_firmware.py' -v
```

Existing ESP32 installations use the project name in `boards.json` and
the signing key ID above for OTA compatibility. Keep both when publishing.
