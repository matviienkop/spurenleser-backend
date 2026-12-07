import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import publish_firmware as publisher


PROFILE = {
    "board_id": "lilygo_t_sim7000g_20200415", "chip": "esp32",
    "layout_id": "tracker_ota_v1", "project_name": "spurtrak_tsim7000g_20200415",
}


def application(project=PROFILE["project_name"], version="0.7.1", chip=0,
                board=PROFILE["board_id"], layout=PROFILE["layout_id"], release=701, embedded_chip="esp32", padding=0):
    header = bytearray(24)
    header[0], header[1], header[23] = 0xE9, 1, 1
    struct.pack_into("<H", header, 12, chip)
    descriptor = bytearray(364)
    struct.pack_into("<I", descriptor, 0, 0xABCD5432)
    descriptor[16:16 + len(version)] = version.encode("ascii")
    descriptor[48:48 + len(project)] = project.encode("ascii")
    descriptor[256:264] = b"SPUROTA1"
    for offset, value in ((264, board), (312, embedded_chip), (328, layout)):
        descriptor[offset:offset + len(value)] = value.encode("ascii")
    struct.pack_into("<I", descriptor, 360, release)
    descriptor.extend(bytes(padding))
    image = header + struct.pack("<II", 0x3F400020, len(descriptor)) + descriptor
    checksum = 0xEF
    for value in descriptor:
        checksum ^= value
    image.extend(bytes(15 - len(image) % 16))
    image.append(checksum)
    return bytes(image) + hashlib.sha256(image).digest()


class PublishFirmwareTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.image = self.root / "application.bin"
        self.image.write_bytes(application())
        self.directory = self.root / "published"
        self.key = self.root / "signing.pem"
        self.public = self.root / "public.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", str(self.key)], check=True, capture_output=True)
        self.key.chmod(0o600)
        subprocess.run(["openssl", "pkey", "-in", str(self.key), "-pubout", "-out", str(self.public)], check=True, capture_output=True)
        trusted = patch.object(publisher, "TRUSTED_PUBLIC_KEY", self.public)
        trusted.start()
        self.addCleanup(trusted.stop)

    def publish(self, **changes):
        options = dict(PROFILE, image_path=self.image, directory=self.directory, version="0.7.1", release=701, signing_key=self.key)
        options.update(changes)
        return publisher.publish(**options)

    def test_signed_image_rejects_tamper_missing_key_and_wrong_key(self):
        image = self.image.read_bytes()
        signature = publisher.sign_image(image, self.key)
        self.assertTrue(publisher.verify_signature(image, signature))
        self.assertFalse(publisher.verify_signature(image + b"tampered", signature))
        self.assertFalse(publisher.verify_signature(image, "00" * 64))
        self.assertFalse(publisher.verify_signature(image, signature[:-2]))
        with self.assertRaises(ValueError):
            self.publish(signing_key=None)
        wrong = self.root / "wrong.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", str(wrong)], check=True, capture_output=True)
        wrong.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.publish(signing_key=wrong)
        self.key.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "must not be accessible"):
            self.publish()
        self.assertFalse(self.directory.exists())

    def test_detached_signature_publishes_without_private_key(self):
        signature = publisher.sign_image(self.image.read_bytes(), self.key)
        with self.assertRaises(ValueError):
            self.publish(signature=signature)
        with self.assertRaises(ValueError):
            self.publish(signing_key=None, signature="00" * 64)
        metadata = self.publish(signing_key=None, signature=signature)
        self.assertEqual(signature, metadata["signature"])
        self.assertEqual(publisher.SIGNING_KEY_ID, metadata["key_id"])
        self.assertEqual(publisher.SIGNATURE_ALGORITHM, metadata["signature_algorithm"])

    def test_existing_unsigned_release_is_retained_during_transition(self):
        self.directory.mkdir()
        legacy = dict(PROFILE, version="0.7.0", release=700, size=1, sha256="a" * 64, file="a" * 64 + ".bin")
        (self.directory / "catalog.json").write_text(json.dumps([legacy]))
        self.publish()
        self.assertEqual(legacy, json.loads((self.directory / "catalog.json").read_text())[0])

    def test_artifact_catalog_and_digest_are_consistent(self):
        metadata = self.publish()
        self.assertEqual(hashlib.sha256(self.image.read_bytes()).hexdigest(), metadata["sha256"])
        self.assertTrue(publisher.verify_signature(self.image.read_bytes(), metadata["signature"]))
        self.assertEqual(self.image.read_bytes(), (self.directory / metadata["file"]).read_bytes())
        self.assertEqual([metadata], json.loads((self.directory / "catalog.json").read_text()))
        self.assertEqual(0o444, (self.directory / metadata["file"]).stat().st_mode & 0o777)
        self.assertFalse(list(self.directory.glob(".image-*")))
        self.assertFalse(list(self.directory.glob(".catalog-*")))

    def test_board_identity_and_embedded_metadata_cannot_be_relabelled(self):
        for changes in ({"board_id": "another_board"}, {"chip": "esp32s3"},
                        {"layout_id": "other_layout"}, {"project_name": "other_project"},
                        {"version": "0.7.2"}, {"version": "../version"}, {"release": 0}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.publish(**changes)
        for raw in (application(project="other_project"), application(chip=9),
                    application(board="wrong_board"), application(layout="wrong_layout"),
                    application(release=700), application(embedded_chip="esp32s3")):
            self.image.write_bytes(raw)
            with self.assertRaises(ValueError):
                self.publish()
        self.assertFalse(self.directory.exists())

    def test_truncated_corrupt_and_wrong_header_images_are_rejected(self):
        source = application()
        invalid = [source[:24], source[:-1], bytes([0]) + source[1:]]
        for offset in (1, 23, 28, 32, 288, 300, 319):
            changed = bytearray(source)
            changed[offset] ^= 0x7F
            invalid.append(bytes(changed))
        for raw in invalid:
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                self.image.write_bytes(raw)
                self.publish()
        self.assertFalse(self.directory.exists())

    def test_valid_image_exceeding_layout_capacity_is_rejected(self):
        self.image.write_bytes(application(padding=3 * 1024 * 1024))
        with self.assertRaisesRegex(ValueError, "image size"):
            self.publish()
        self.assertFalse(self.directory.exists())

    def test_duplicate_and_lower_release_do_not_change_catalog(self):
        self.publish()
        original = (self.directory / "catalog.json").read_bytes()
        for release in (701, 700):
            with self.assertRaises(ValueError):
                self.publish(release=release)
        self.assertEqual(original, (self.directory / "catalog.json").read_bytes())
        self.image.write_bytes(application(release=702))
        second = self.publish(release=702)
        self.assertEqual(2, len(json.loads((self.directory / "catalog.json").read_text())))
        self.assertEqual(self.image.read_bytes(), (self.directory / second["file"]).read_bytes())

    def test_existing_content_addressed_collision_is_never_overwritten(self):
        digest = hashlib.sha256(self.image.read_bytes()).hexdigest()
        self.directory.mkdir()
        artifact = self.directory / (digest + ".bin")
        artifact.write_bytes(b"corrupt existing artifact")
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual(b"corrupt existing artifact", artifact.read_bytes())
        self.assertFalse((self.directory / "catalog.json").exists())

    def test_profiles_share_catalog_but_not_embedded_project_identity(self):
        other = dict(PROFILE, board_id="second_board", project_name="second_board_firmware")
        registry = self.root / "boards.json"
        registry.write_text(json.dumps([PROFILE, other]))
        with patch.object(publisher, "REGISTRY", registry):
            first = self.publish()
            with self.assertRaises(ValueError):
                self.publish(**other)
            self.image.write_bytes(application(project=other["project_name"], board=other["board_id"], release=1))
            second = self.publish(**other, release=1)
        self.assertEqual([first, second], json.loads((self.directory / "catalog.json").read_text()))
        self.assertTrue((self.directory / first["file"]).is_file())
        self.assertTrue((self.directory / second["file"]).is_file())

    def test_registry_cannot_assign_same_embedded_project_to_multiple_boards(self):
        registry = self.root / "boards.json"
        registry.write_text(json.dumps([PROFILE, dict(PROFILE, board_id="second_board")]))
        with patch.object(publisher, "REGISTRY", registry), self.assertRaises(ValueError):
            self.publish()

    def test_failed_catalog_replace_preserves_previous_release(self):
        first = self.publish()
        self.image.write_bytes(application(version="0.7.2", release=702))
        with patch.object(publisher.os, "replace", side_effect=OSError("publication interrupted")):
            with self.assertRaises(OSError):
                self.publish(version="0.7.2", release=702)
        self.assertEqual([first], json.loads((self.directory / "catalog.json").read_text()))
        self.assertFalse(list(self.directory.glob(".catalog-*")))
        self.publish(version="0.7.2", release=702)
        self.assertEqual(2, len(json.loads((self.directory / "catalog.json").read_text())))


if __name__ == "__main__":
    unittest.main()
