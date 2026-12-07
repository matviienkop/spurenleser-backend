package pl.pasha.spurenleser.backend;

import com.mongodb.client.model.FindOneAndUpdateOptions;
import com.mongodb.client.model.ReturnDocument;
import jakarta.servlet.http.HttpServletRequest;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Semaphore;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import org.bson.Document;
import org.bson.types.Binary;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.stereotype.Service;

@Service
public class AuthService {
    private static final String USER_ATTRIBUTE = AuthService.class.getName() + ".user";
    private static final String SESSION_ATTRIBUTE = AuthService.class.getName() + ".session";
    private static final Pattern EMAIL = Pattern.compile("[^\\s@<>(),;:\"\\\\]+@[^\\s@<>(),;:\"\\\\]+");
    private final Store store;
    private final Semaphore kdfSlots = new Semaphore(4);
    private final String dummyPassword = BCrypt.hashpw("unusable-" + Api.secret(""), BCrypt.gensalt(12));
    private final String trustedProxy;

    public AuthService(Store store, @Value("${TRUSTED_PROXY_IP:}") String trustedProxy) {
        this.store = store;
        this.trustedProxy = trustedProxy.trim();
        if (!this.trustedProxy.isEmpty() && Objects.isNull(literalAddress(this.trustedProxy))) {
            throw new IllegalArgumentException("invalid TRUSTED_PROXY_IP");
        }
    }

    public Document authenticate(HttpServletRequest request) {
        Object cached = request.getAttribute(USER_ATTRIBUTE);
        if (cached instanceof Document user) {
            return user;
        }
        String token = Api.bearer(request, "usr_");
        if (token.isEmpty()) {
            throw Api.error(401, "authentication_required");
        }
        Document session = store.collection("sessions").find(new Document("_id", Api.digest(token))
                .append("expires_at", new Document("$gt", new Date()))).first();
        if (Objects.isNull(session)) {
            throw Api.error(401, "authentication_required");
        }
        Document user = store.collection("users").find(new Document("_id", session.getString("user_id"))).first();
        if (Objects.isNull(user) || authVersion(user) != authVersion(session)) {
            throw Api.error(401, "authentication_required");
        }
        request.setAttribute(USER_ATTRIBUTE, user);
        request.setAttribute(SESSION_ATTRIBUTE, session);
        return user;
    }

    public Document session(HttpServletRequest request) {
        authenticate(request);
        return (Document) request.getAttribute(SESSION_ATTRIBUTE);
    }

    public String user(HttpServletRequest request) {
        return authenticate(request).getString("_id");
    }

    public Document owned(HttpServletRequest request, String id) {
        Document device = store.collection("devices").find(new Document("_id", id)
                .append("owner_id", user(request)).append("deleting", new Document("$ne", true))).first();
        if (Objects.isNull(device)) {
            throw Api.error(404, "device_not_found");
        }
        return device;
    }

    public Document device(HttpServletRequest request) {
        String token = Api.bearer(request, "dev_");
        if (token.isEmpty()) {
            throw Api.error(401, "device_authentication_required");
        }
        Document device = store.collection("devices").find(new Document("token_hash", Api.digest(token))
                .append("deleting", new Document("$ne", true))).first();
        if (Objects.isNull(device)) {
            throw Api.error(401, "device_authentication_required");
        }
        if (Objects.toString(device.get("owner_id"), "").isEmpty()) {
            throw Api.error(403, "device_not_claimed");
        }
        return device;
    }

    public void allow(HttpServletRequest request, String key, int limit) {
        long window = Instant.now().getEpochSecond() / 300;
        Document result = store.collection("auth_limits").findOneAndUpdate(
                new Document("_id", Api.digest(key + ":" + window)),
                new Document("$inc", new Document("count", 1)).append("$setOnInsert",
                        new Document("expires_at", Date.from(Instant.ofEpochSecond((window + 2) * 300)))),
                new FindOneAndUpdateOptions().upsert(true).returnDocument(ReturnDocument.AFTER));
        if (((Number) result.get("count")).longValue() > limit) {
            throw Api.error(429, "rate_limited");
        }
    }

    public void allowAuth(HttpServletRequest request) {
        allow(request, "ip:" + clientIp(request), 30);
    }

    String clientIp(HttpServletRequest request) {
        String peer = request.getRemoteAddr();
        InetAddress configured = literalAddress(trustedProxy);
        InetAddress remote = literalAddress(peer);
        if (Objects.nonNull(configured) && configured.equals(remote)) {
            InetAddress supplied = literalAddress(request.getHeader("X-Tracker-Client-IP"));
            if (Objects.nonNull(supplied)) {
                return supplied.getHostAddress();
            }
        }
        return peer;
    }

    private static InetAddress literalAddress(String address) {
        if (Objects.isNull(address) || address.isBlank()) {
            return null;
        }
        if (!address.matches("[0-9.]+") && !address.matches("[0-9a-fA-F:]+")) {
            return null;
        }
        if (address.contains(".") && !address.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}")) {
            return null;
        }
        if (!address.contains(".") && !address.contains(":")) {
            return null;
        }
        try {
            return InetAddress.getByName(address);
        } catch (UnknownHostException exception) {
            return null;
        }
    }

    public Map<String, Object> issueSession(Document user, String method) {
        String token = Api.secret("usr_");
        Instant now = Instant.now();
        Instant expiry = now.plusSeconds(86400);
        store.collection("sessions").insertOne(new Document("_id", Api.digest(token))
                .append("user_id", user.getString("_id")).append("expires_at", Date.from(expiry))
                .append("auth_version", authVersion(user)).append("method", method).append("created_at", Date.from(now)));
        return Map.of("access_token", token, "token_type", "Bearer", "expires_at", expiry.toString(),
                "user_id", user.getString("_id"));
    }

    public <T> T withKdf(Supplier<T> operation) {
        if (!kdfSlots.tryAcquire()) {
            throw Api.error(503, "authentication_busy");
        }
        try {
            return operation.get();
        } finally {
            kdfSlots.release();
        }
    }

    boolean passwordMatches(Document user, String password) {
        String encoded = Objects.isNull(user) ? "" : passwordHash(user);
        boolean present = !encoded.isEmpty();
        try {
            return BCrypt.checkpw(password, present ? encoded : dummyPassword) && present;
        } catch (IllegalArgumentException exception) {
            // Go rejects malformed stored hashes as invalid credentials too.
            return false;
        }
    }

    static String passwordHash(Document user) {
        Object value = user.get("password_hash");
        if (value instanceof Binary binary) {
            return new String(binary.getData(), StandardCharsets.UTF_8);
        }
        if (value instanceof byte[] bytes) {
            return new String(bytes, StandardCharsets.UTF_8);
        }
        return value instanceof String text ? text : "";
    }

    static Binary hashPassword(String password) {
        return new Binary(BCrypt.hashpw(password, BCrypt.gensalt(12)).getBytes(StandardCharsets.UTF_8));
    }

    static long authVersion(Document document) {
        Object version = document.get("auth_version");
        return version instanceof Number number ? number.longValue() : 0;
    }

    static int byteLength(String value) {
        return value.getBytes(StandardCharsets.UTF_8).length;
    }

    static String normalizeEmail(String value) {
        return value.trim().toLowerCase(Locale.ROOT);
    }

    static boolean validEmail(String value) {
        if (byteLength(value) > 254 || !EMAIL.matcher(value).matches()) {
            return false;
        }
        String local = value.substring(0, value.indexOf('@'));
        return !local.startsWith(".") && !local.endsWith(".") && !local.contains("..");
    }
}
