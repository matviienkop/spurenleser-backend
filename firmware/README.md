# OTA artifact publication

`boards.json` binds each physical board revision to its chip, partition layout and unique ESP-IDF project name. Adding hardware requires a separate profile and firmware project identity. Publication refuses unknown boards or mismatched identities; there is no command-line registry override.

Build the application first, then publish its application `.bin` (not a merged flash image):

```sh
python3 backend/scripts/publish_firmware.py \
  --image /absolute/path/to/application.bin \
  --board-id lilygo_t_sim7000g_20200415 \
  --chip esp32 \
  --layout-id tracker_ota_v1 \
  --project-name spurtrak_tsim7000g_20200415 \
  --version 0.8.0 \
  --release 800 \
  --directory /absolute/path/to/firmware-directory
```

Version and project must exactly match the embedded ESP-IDF application descriptor. The following 108-byte custom descriptor must contain magic `SPUROTA1`, the exact board ID, chip, layout ID and uint32 release; relabelling an image with different CLI metadata is rejected. Only ESP32 application images are supported, including validation of segment bounds, checksum and appended SHA-256 when present. The `tracker_ota_v1` layout limits the application to its 3 MiB OTA partition. Additional layouts require an explicit capacity in the publisher. Secure-boot signed images are not supported.

Each publication creates an immutable `<sha256>.bin` and atomically replaces `catalog.json`, an array containing `board_id`, `chip`, `layout_id`, `project_name`, `version`, `release`, `sha256`, `size` and `file`. Other boards and earlier releases remain in the catalog. A positive integer release must increase for that board; duplicate releases are rejected even when bytes match. Baseline `0.7.0` uses release `700`; candidate `0.8.0` uses `800`. Release numbers, rather than version-string ordering, determine upgrade order.

Publication takes an exclusive directory lock and syncs files and directory entries. A failed catalog replacement leaves the old catalog intact; an unreferenced immutable artifact can remain and be reused on retry. Successful output is only the public release metadata as JSON. Serve the directory read-only to the backend and publish through this tool rather than editing the catalog manually.

Run the isolated tests:

```sh
python3 -m unittest discover -s backend/scripts -p 'test_publish_firmware.py' -v
```
