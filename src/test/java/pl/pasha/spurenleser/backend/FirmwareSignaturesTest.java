package pl.pasha.spurenleser.backend;

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FirmwareSignaturesTest {
    @Test
    void pinnedKeyVerifiesTheFirmwareHostVectorAndRejectsTamper() throws Exception {
        byte[] image = "Spurtrak OTA signature self-test v1".getBytes(StandardCharsets.UTF_8);
        String signature = "58802f4b43cb86bb3c1d1b072dbdb8277ac0835a7368949f326be3ba677d5e4a95eba789e492f787120ee77cb931d58363f8bfa48458dd91638f193c2f256b14";
        assertTrue(FirmwareSignatures.verify(image, signature, FirmwareSignatures.trustedKey()));
        assertFalse(FirmwareSignatures.verify("tampered".getBytes(StandardCharsets.UTF_8), signature, FirmwareSignatures.trustedKey()));
        assertFalse(FirmwareSignatures.verify(image, "00".repeat(64), FirmwareSignatures.trustedKey()));
        assertFalse(FirmwareSignatures.verify(image, "invalid", FirmwareSignatures.trustedKey()));
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        assertFalse(FirmwareSignatures.verify(image, signature, generator.generateKeyPair().getPublic()));
    }
}
