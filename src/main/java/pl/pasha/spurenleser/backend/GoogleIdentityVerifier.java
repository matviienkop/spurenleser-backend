package pl.pasha.spurenleser.backend;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.function.Supplier;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class GoogleIdentityVerifier {
    public record Identity(String subject, String email, boolean authoritative) {
    }

    private final String clientId;
    private final Supplier<JWKSet> keySource;
    private JWKSet cachedKeys;
    private Instant fetchedAt = Instant.EPOCH;

    @Autowired
    public GoogleIdentityVerifier(@Value("${GOOGLE_CLIENT_ID:}") String clientId) {
        this(clientId, GoogleIdentityVerifier::fetchKeys);
    }

    GoogleIdentityVerifier(String clientId, Supplier<JWKSet> keySource) {
        this.clientId = clientId.trim();
        this.keySource = keySource;
        if (!this.clientId.isEmpty() && (this.clientId.length() > 255
                || !this.clientId.endsWith(".apps.googleusercontent.com")
                || this.clientId.chars().anyMatch(Character::isWhitespace))) {
            throw new IllegalArgumentException("invalid GOOGLE_CLIENT_ID");
        }
    }

    public String requireConfigured() {
        if (clientId.isEmpty()) {
            throw Api.error(503, "google_login_not_configured");
        }
        return clientId;
    }

    public Identity verify(String token, String nonce) {
        requireConfigured();
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            if (!JWSAlgorithm.RS256.equals(jwt.getHeader().getAlgorithm())) {
                throw new IllegalArgumentException("invalid algorithm");
            }
            JWK key = key(jwt.getHeader().getKeyID());
            if (!(key instanceof RSAKey rsa) || !jwt.verify(new RSASSAVerifier(rsa.toRSAPublicKey()))) {
                throw new IllegalArgumentException("invalid signature");
            }
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            Instant now = Instant.now();
            String issuer = claims.getIssuer();
            String subject = claims.getSubject();
            String actualNonce = claims.getStringClaim("nonce");
            if (!("accounts.google.com".equals(issuer) || "https://accounts.google.com".equals(issuer))
                    || !claims.getAudience().contains(clientId)
                    || Objects.isNull(claims.getExpirationTime())
                    || !claims.getExpirationTime().toInstant().isAfter(now)
                    || (Objects.nonNull(claims.getIssueTime())
                        && claims.getIssueTime().toInstant().isAfter(now.plusSeconds(60)))
                    || Objects.isNull(subject) || subject.isEmpty() || AuthService.byteLength(subject) > 255
                    || Objects.isNull(actualNonce)
                    || !MessageDigest.isEqual(actualNonce.getBytes(StandardCharsets.UTF_8),
                            nonce.getBytes(StandardCharsets.UTF_8))
                    || !Boolean.TRUE.equals(claims.getBooleanClaim("email_verified"))) {
                throw new IllegalArgumentException("invalid claims");
            }
            String rawEmail = claims.getStringClaim("email");
            String email = AuthService.normalizeEmail(Objects.isNull(rawEmail) ? "" : rawEmail);
            if (!AuthService.validEmail(email)) {
                throw new IllegalArgumentException("invalid email");
            }
            String hostedDomain = claims.getStringClaim("hd");
            return new Identity(subject, email, email.endsWith("@gmail.com")
                    || (Objects.nonNull(hostedDomain) && !hostedDomain.isEmpty()));
        } catch (Exception exception) {
            throw Api.error(401, "invalid_google_token");
        }
    }

    private synchronized JWK key(String keyId) {
        Instant now = Instant.now();
        if (Objects.isNull(cachedKeys) || fetchedAt.plusSeconds(3600).isBefore(now)) {
            cachedKeys = keySource.get();
            fetchedAt = now;
        }
        JWK result = cachedKeys.getKeyByKeyId(keyId);
        if (Objects.isNull(result) && fetchedAt.plusSeconds(60).isBefore(now)) {
            cachedKeys = keySource.get();
            fetchedAt = now;
            result = cachedKeys.getKeyByKeyId(keyId);
        }
        return result;
    }

    private static JWKSet fetchKeys() {
        HttpRequest request = HttpRequest.newBuilder(URI.create("https://www.googleapis.com/oauth2/v3/certs"))
                .timeout(Duration.ofSeconds(5)).GET().build();
        try (HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()) {
            CompletableFuture<HttpResponse<byte[]>> pending = client.sendAsync(request, HttpResponse.BodyHandlers.ofByteArray());
            try {
                HttpResponse<byte[]> response = pending.get(5, TimeUnit.SECONDS);
                byte[] body = response.body();
                if (response.statusCode() != 200 || body.length > 262144) {
                    throw new IllegalStateException("Google keys unavailable");
                }
                return JWKSet.parse(new String(body, StandardCharsets.UTF_8));
            } catch (InterruptedException exception) {
                pending.cancel(true);
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Google keys interrupted", exception);
            } catch (Exception exception) {
                pending.cancel(true);
                throw new IllegalStateException("Google keys unavailable", exception);
            }
        }
    }
}
