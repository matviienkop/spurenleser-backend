#!/usr/bin/env python3
"""Validate an ESP-IDF application and publish an immutable local OTA artifact."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

REGISTRY = Path(__file__).resolve().parents[1] / "firmware" / "boards.json"
IDENTITY_FIELDS = ("board_id", "chip", "layout_id", "project_name")
FIELDS = set(IDENTITY_FIELDS) | {"version", "release", "sha256", "size", "file"}
SIGNATURE_FIELDS = {"signature_algorithm", "key_id", "signature"}
SIGNATURE_ALGORITHM = "ecdsa-p256-sha256"
SIGNING_KEY_ID = "spurtrak-ota-p256-v1"
TRUSTED_PUBLIC_KEY = REGISTRY.parent / "ota-signing-public.pem"
CHIPS = {"esp32": 0}
LAYOUT_CAPACITIES = {"tracker_ota_v1": 3 * 1024 * 1024}


def der_signature_to_raw(der):
    if len(der) < 8 or der[0] != 0x30 or der[1] != len(der) - 2:
        raise ValueError("Invalid ECDSA signature encoding")
    values, offset = [], 2
    for _ in range(2):
        if offset + 2 > len(der) or der[offset] != 2:
            raise ValueError("Invalid ECDSA signature integer")
        size = der[offset + 1]
        start, offset = offset + 2, offset + 2 + size
        value = der[start:offset]
        if not value or len(value) != size or value[0] & 0x80 or len(value) > 33:
            raise ValueError("Invalid ECDSA signature integer")
        if len(value) > 1 and value[0] == 0 and not value[1] & 0x80:
            raise ValueError("Noncanonical ECDSA signature integer")
        number = int.from_bytes(value, "big")
        if not 0 < number < 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551:
            raise ValueError("Invalid ECDSA signature scalar")
        values.append(number.to_bytes(32, "big"))
    if offset != len(der):
        raise ValueError("Trailing ECDSA signature data")
    return b"".join(values)


def raw_signature_to_der(raw):
    if len(raw) != 64:
        raise ValueError("Invalid ECDSA signature length")
    encoded = bytearray()
    for value in (raw[:32], raw[32:]):
        value = value.lstrip(b"\0") or b"\0"
        if value[0] & 0x80:
            value = b"\0" + value
        encoded.extend(bytes((2, len(value))) + value)
    return bytes((0x30, len(encoded))) + encoded


def verify_signature(image, signature):
    if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{128}", signature):
        return False
    with tempfile.NamedTemporaryFile() as output:
        output.write(raw_signature_to_der(bytes.fromhex(signature)))
        output.flush()
        result = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(TRUSTED_PUBLIC_KEY),
                                 "-signature", output.name], input=image, capture_output=True)
    return result.returncode == 0


def sign_image(image, signing_key):
    if not signing_key:
        raise ValueError("A private signing key is required")
    key = Path(signing_key)
    if key.stat().st_mode & 0o077:
        raise ValueError("Private signing key must not be accessible to group or other users")
    public = subprocess.run(["openssl", "pkey", "-in", str(key), "-passin", "pass:", "-pubout", "-outform", "DER"],
                            capture_output=True)
    trusted = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(TRUSTED_PUBLIC_KEY), "-outform", "DER"],
                             capture_output=True)
    if public.returncode or trusted.returncode or public.stdout != trusted.stdout:
        raise ValueError("Signing key does not match the trusted OTA public key")
    signed = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(key), "-passin", "pass:"],
                            input=image, capture_output=True)
    if signed.returncode:
        raise ValueError("Could not sign firmware image")
    signature = der_signature_to_raw(signed.stdout).hex()
    if not verify_signature(image, signature):
        raise ValueError("Generated firmware signature did not verify")
    return signature


def safe_identifier(value, name, maximum=64):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", value) or len(value) > maximum:
        raise ValueError(f"Invalid {name}")


def board_profile(identity):
    profiles = json.loads(REGISTRY.read_text(encoding="utf-8"))
    if not isinstance(profiles, list):
        raise ValueError("Board registry must be an array")
    boards, projects = set(), set()
    for profile in profiles:
        if not isinstance(profile, dict) or set(profile) != set(IDENTITY_FIELDS):
            raise ValueError("Invalid board registry entry")
        for field in IDENTITY_FIELDS:
            safe_identifier(profile[field], field, 31 if field == "project_name" else 64)
        if profile["board_id"] in boards or profile["project_name"] in projects:
            raise ValueError("Board IDs and embedded project names must be unique")
        boards.add(profile["board_id"])
        projects.add(profile["project_name"])
    matches = [profile for profile in profiles if profile["board_id"] == identity["board_id"]]
    if len(matches) != 1 or matches[0] != identity:
        raise ValueError("Board, chip, layout and embedded project must match a registered profile")
    if identity["chip"] not in CHIPS:
        raise ValueError("Unsupported chip")


def descriptor_string(raw, offset, size=32):
    value = raw[offset:offset + size]
    if b"\0" not in value:
        raise ValueError("Application descriptor string is not terminated")
    return value.split(b"\0", 1)[0].decode("ascii")


def validate_image(image, identity, version, release):
    chip, project_name = identity["chip"], identity["project_name"]
    capacity = LAYOUT_CAPACITIES.get(identity["layout_id"])
    if capacity is None:
        raise ValueError("Unsupported partition layout")
    if len(image) < 396 or len(image) > capacity:
        raise ValueError("Invalid application image size")
    if image[0] != 0xE9 or not 1 <= image[1] <= 16:
        raise ValueError("Invalid ESP image header")
    if chip not in CHIPS or struct.unpack_from("<H", image, 12)[0] != CHIPS[chip]:
        raise ValueError("Image chip does not match the board")
    if image[23] not in (0, 1):
        raise ValueError("Invalid image hash flag")
    if struct.unpack_from("<I", image, 28)[0] < 364 or struct.unpack_from("<I", image, 32)[0] != 0xABCD5432:
        raise ValueError("Missing ESP application descriptor")
    if descriptor_string(image, 48) != version or descriptor_string(image, 80) != project_name:
        raise ValueError("Image version or embedded project does not match the release")
    if image[288:296] != b"SPUROTA1":
        raise ValueError("Missing Spurenleser OTA identity descriptor")
    for field, offset, size in (("board_id", 296, 48), ("chip", 344, 16), ("layout_id", 360, 32)):
        if descriptor_string(image, offset, size) != identity[field]:
            raise ValueError(f"Embedded {field} does not match the registered board")
    if struct.unpack_from("<I", image, 392)[0] != release:
        raise ValueError("Embedded release does not match the requested release")
    offset, checksum = 24, 0xEF
    for _ in range(image[1]):
        if offset + 8 > len(image):
            raise ValueError("Truncated image segment header")
        length = struct.unpack_from("<I", image, offset + 4)[0]
        offset += 8
        if offset + length > len(image):
            raise ValueError("Truncated image segment")
        for value in image[offset:offset + length]:
            checksum ^= value
        offset += length
    checksum_offset = offset + (15 - offset % 16)
    if checksum_offset >= len(image) or image[checksum_offset] != checksum:
        raise ValueError("Invalid image checksum")
    end = checksum_offset + 1
    if image[23]:
        if image[end:end + 32] != hashlib.sha256(image[:end]).digest():
            raise ValueError("Invalid appended image digest")
        end += 32
    if end != len(image):
        raise ValueError("Unexpected trailing image data; ESP secure-boot signature trailers are not supported")


def read_catalog(path):
    if path.is_symlink():
        raise ValueError("Catalog must not be a symlink")
    catalog = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    if not isinstance(catalog, list):
        raise ValueError("Catalog must be an array")
    releases = set()
    for entry in catalog:
        if not isinstance(entry, dict) or set(entry) not in (FIELDS, FIELDS | SIGNATURE_FIELDS):
            raise ValueError("Invalid existing catalog entry")
        if set(entry) == FIELDS | SIGNATURE_FIELDS:
            if entry["signature_algorithm"] != SIGNATURE_ALGORITHM or entry["key_id"] != SIGNING_KEY_ID or not isinstance(entry["signature"], str) or not re.fullmatch(r"[0-9a-f]{128}", entry["signature"]):
                raise ValueError("Invalid existing catalog signature")
        for field in (*IDENTITY_FIELDS, "version"):
            safe_identifier(entry[field], field, 31 if field in ("version", "project_name") else 64)
        if type(entry["release"]) is not int or entry["release"] <= 0 or type(entry["size"]) is not int or entry["size"] <= 0:
            raise ValueError("Invalid catalog release or size")
        if not isinstance(entry["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]) or entry["file"] != entry["sha256"] + ".bin":
            raise ValueError("Invalid catalog artifact digest")
        if set(entry) == FIELDS and entry["release"] > 800:
            raise ValueError("Unsigned firmware releases above 800 are forbidden")
        key = (entry["board_id"], entry["release"])
        if key in releases:
            raise ValueError("Duplicate release in catalog")
        releases.add(key)
    return catalog


def sync_directory(directory):
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def publish(image_path, directory, board_id, chip, layout_id, project_name, version, release, signing_key=None, signature=None):
    identity = dict(zip(IDENTITY_FIELDS, (board_id, chip, layout_id, project_name)))
    board_profile(identity)
    safe_identifier(version, "version", 31)
    if type(release) is not int or not 0 < release <= 0xFFFFFFFF:
        raise ValueError("Release must be a positive uint32 integer")
    image = Path(image_path).read_bytes()
    validate_image(image, identity, version, release)
    digest = hashlib.sha256(image).hexdigest()
    if bool(signing_key) == bool(signature):
        raise ValueError("Exactly one signing key or detached signature is required")
    if signing_key:
        signature = sign_image(image, signing_key)
    elif not verify_signature(image, signature):
        raise ValueError("Detached signature does not match the image and trusted OTA key")
    entry = dict(identity, version=version, release=release, sha256=digest, size=len(image), file=digest + ".bin",
                 signature_algorithm=SIGNATURE_ALGORITHM, key_id=SIGNING_KEY_ID, signature=signature)
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(directory / ".publish.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_fd, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        catalog_path = directory / "catalog.json"
        catalog = read_catalog(catalog_path)
        previous = [item["release"] for item in catalog if item["board_id"] == board_id]
        if previous and release <= max(previous):
            raise ValueError("Release must increase monotonically for this board; duplicates are forbidden")
        artifact = directory / entry["file"]
        if artifact.is_symlink():
            raise ValueError("Artifact must not be a symlink")
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=directory, prefix=".image-", delete=False) as output:
                temporary = Path(output.name)
                output.write(image)
                output.flush()
                os.fchmod(output.fileno(), 0o444)
                os.fsync(output.fileno())
            try:
                os.link(temporary, artifact)
            except FileExistsError:
                if artifact.read_bytes() != image:
                    raise ValueError("Immutable artifact already exists with different contents") from None
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        sync_directory(directory)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, prefix=".catalog-", delete=False) as output:
                temporary = Path(output.name)
                json.dump(catalog + [entry], output, indent=2, ensure_ascii=True)
                output.write("\n")
                output.flush()
                os.fchmod(output.fileno(), 0o644)
                os.fsync(output.fileno())
            os.replace(temporary, catalog_path)
            sync_directory(directory)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    return entry


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("image", "directory", "board-id", "chip", "layout-id", "project-name", "version"):
        parser.add_argument("--" + argument, required=True)
    parser.add_argument("--release", required=True, type=int)
    signing = parser.add_mutually_exclusive_group(required=True)
    signing.add_argument("--signing-key")
    signing.add_argument("--signature")
    arguments = vars(parser.parse_args())
    arguments["image_path"] = arguments.pop("image")
    try:
        entry = publish(**arguments)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(json.dumps(entry, sort_keys=True))


if __name__ == "__main__":
    main()
