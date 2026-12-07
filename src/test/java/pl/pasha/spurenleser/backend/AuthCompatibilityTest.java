package pl.pasha.spurenleser.backend;

import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.Map;
import org.bson.Document;
import org.bson.types.Binary;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.crypto.bcrypt.BCrypt;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AuthCompatibilityTest {
    @Test
    void acceptsLocalDomainsAndRejectsMalformedLocalParts() {
        assertTrue(AuthService.validEmail("tracker@localhost"));
        assertTrue(AuthService.validEmail("tracker+tag@example.com"));
        assertFalse(AuthService.validEmail(".tracker@example.com"));
        assertFalse(AuthService.validEmail("tracker..tag@example.com"));
        assertFalse(AuthService.validEmail("Tracker <tracker@example.com>"));
    }

    @Test
    void malformedStoredHashesFailAuthenticationAndKdfSlotsRecoverAfterFailure() {
        AuthService auth = new AuthService(null, "");
        assertFalse(auth.passwordMatches(new Document("password_hash", new Binary(new byte[] {1, 2})), "password"));
        ApiException busy = assertThrows(ApiException.class, () -> auth.withKdf(() -> auth.withKdf(() ->
                auth.withKdf(() -> auth.withKdf(() -> auth.withKdf(() -> "unreachable"))))));
        assertEquals(503, busy.status());
        assertEquals("authentication_busy", busy.code());
        assertEquals("available", auth.withKdf(() -> auth.withKdf(() -> auth.withKdf(() ->
                auth.withKdf(() -> "available")))));
    }

    @Test
    void readsGoBsonBinaryPasswordAndWritesCompatibleBcrypt() {
        String password = "correct password for tracker";
        Binary hash = AuthService.hashPassword(password);
        Document legacyUser = new Document("password_hash", new Binary(hash.getData()));
        String encoded = AuthService.passwordHash(legacyUser);
        assertTrue(encoded.startsWith("$2a$12$"));
        assertTrue(BCrypt.checkpw(password, encoded));
        assertFalse(BCrypt.checkpw("incorrect password", encoded));
        assertEquals(encoded, new String(hash.getData(), StandardCharsets.UTF_8));
        assertEquals(0, AuthService.authVersion(legacyUser));
        assertEquals(2, AuthService.authVersion(legacyUser.append("auth_version", 2L)));
    }

    @Test
    void rejectsSpoofedProxyHeadersFromUntrustedPeer() {
        AuthService auth = new AuthService(null, "192.0.2.1");
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("192.0.2.2");
        request.addHeader("X-Tracker-Client-IP", "198.51.100.4");
        request.addHeader("X-Forwarded-For", "198.51.100.5");
        assertEquals("192.0.2.2", auth.clientIp(request));
        request.setRemoteAddr("192.0.2.1");
        assertEquals("198.51.100.4", auth.clientIp(request));
        request.removeHeader("X-Tracker-Client-IP");
        request.addHeader("X-Tracker-Client-IP", "attacker.example");
        assertEquals("192.0.2.1", auth.clientIp(request));
    }

    @Test
    void bluetoothProofMatchesFirmwareProtocolAndResponseHidesCredentials() {
        assertEquals("d2a488c0bcb3fb35177d67834973a1cfee17cc3bd7f43623aa779f9fe365f0a7",
                DeviceController.deviceProof("ab".repeat(32), "c".repeat(64)));
        Document device = new Document("_id", "abcdef123456").append("name", "Tracker")
                .append("created_at", new Date(0)).append("token_hash", "secret").append("claim_hash", "secret")
                .append("owner_id", "private").append("sim_phone", "+48123456789");
        Map<String, Object> output = DeviceController.publicDevice(device);
        assertEquals(4, output.size());
        assertFalse(output.containsKey("token_hash"));
        assertFalse(output.containsKey("claim_hash"));
        assertEquals("+48123456789", output.get("sim_phone"));
    }
}
