package pl.pasha.spurenleser.backend;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.time.Instant;
import java.util.Date;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GoogleIdentityVerifierTest {
    private static final String CLIENT = "test.apps.googleusercontent.com";
    private static RSAKey key;

    @BeforeAll
    static void keys() throws Exception {
        key = new RSAKeyGenerator(2048).keyID("google-key").generate();
    }

    @Test
    void acceptsVerifiedGoogleSignatureAndNormalizesEmail() throws Exception {
        GoogleIdentityVerifier.Identity identity = verifier().verify(token(CLIENT, "nonce", "accounts.google.com",
                "User@GMAIL.COM", true, 600, key), "nonce");
        assertEquals("subject", identity.subject());
        assertEquals("user@gmail.com", identity.email());
        assertTrue(identity.authoritative());
        assertFalse(verifier().verify(token(CLIENT, "nonce", "accounts.google.com", "user@example.com",
                true, 600, key), "nonce").authoritative());
    }

    @Test
    void rejectsWrongAudienceIssuerNonceExpiryAndUnverifiedEmail() throws Exception {
        reject(token("other.apps.googleusercontent.com", "nonce", "accounts.google.com", "user@gmail.com", true, 600, key));
        reject(token(CLIENT, "wrong", "accounts.google.com", "user@gmail.com", true, 600, key));
        reject(token(CLIENT, "nonce", "https://attacker.example", "user@gmail.com", true, 600, key));
        reject(token(CLIENT, "nonce", "accounts.google.com", "user@gmail.com", true, -1, key));
        reject(token(CLIENT, "nonce", "accounts.google.com", "user@gmail.com", false, 600, key));
    }

    @Test
    void rejectsAttackerSignatureEvenWithTrustedKeyId() throws Exception {
        RSAKey attacker = new RSAKeyGenerator(2048).keyID("google-key").generate();
        reject(token(CLIENT, "nonce", "accounts.google.com", "user@gmail.com", true, 600, attacker));
    }

    @Test
    void emptyClientDisablesGoogleWithoutFetchingKeys() {
        GoogleIdentityVerifier verifier = new GoogleIdentityVerifier("", () -> {
            throw new AssertionError("must not fetch keys");
        });
        assertEquals(503, assertThrows(ApiException.class, verifier::requireConfigured).status());
    }

    private static GoogleIdentityVerifier verifier() {
        return new GoogleIdentityVerifier(CLIENT, () -> new JWKSet(key.toPublicJWK()));
    }

    private static void reject(String token) {
        ApiException error = assertThrows(ApiException.class, () -> verifier().verify(token, "nonce"));
        assertEquals(401, error.status());
        assertEquals("invalid_google_token", error.code());
    }

    private static String token(String audience, String nonce, String issuer, String email,
            boolean verified, long expiry, RSAKey signingKey) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder().subject("subject").issuer(issuer).audience(audience)
                .issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(expiry)))
                .claim("nonce", nonce).claim("email", email).claim("email_verified", verified).build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("google-key").build(), claims);
        jwt.sign(new RSASSASigner(signingKey));
        return jwt.serialize();
    }
}
