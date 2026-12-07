package pl.pasha.spurenleser.backend;

import com.mongodb.MongoException;
import com.mongodb.client.model.FindOneAndUpdateOptions;
import com.mongodb.client.model.ReturnDocument;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.bson.Document;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AuthController {
    private final Store store;
    private final AuthService auth;
    private final GoogleIdentityVerifier google;

    public AuthController(Store store, AuthService auth, GoogleIdentityVerifier google) {
        this.store = store;
        this.auth = auth;
        this.google = google;
    }

    private record Credentials(String email, String password) { }

    private Credentials credentials(HttpServletRequest request) {
        auth.allowAuth(request);
        Map<String, Object> input = Api.body(request, 4096, "email", "password");
        String email = AuthService.normalizeEmail(Api.text(input, "email"));
        String password = Api.text(input, "password");
        int length = AuthService.byteLength(password);
        if (!AuthService.validEmail(email) || length < 12 || length > 72) {
            throw Api.error(400, "invalid_credentials_format");
        }
        auth.allow(request, "email:" + email, 10);
        return new Credentials(email, password);
    }

    @PostMapping("/v1/auth/register")
    public ResponseEntity<Object> register(HttpServletRequest request) {
        Credentials credentials = credentials(request);
        return auth.withKdf(() -> {
            Document user = new Document("_id", Api.secret("user_")).append("email", credentials.email())
                    .append("password_hash", AuthService.hashPassword(credentials.password())).append("auth_version", 0L);
            try {
                store.collection("users").insertOne(user);
            } catch (MongoException exception) {
                if (exception.getCode() == 11000) {
                    throw Api.error(409, "account_exists");
                }
                throw exception;
            }
            return Api.response(201, Map.of("user_id", user.getString("_id")));
        });
    }

    @PostMapping("/v1/auth/login")
    public ResponseEntity<Object> login(HttpServletRequest request) {
        Credentials credentials = credentials(request);
        return auth.withKdf(() -> {
            Document user = store.collection("users").find(new Document("email", credentials.email())).first();
            if (!auth.passwordMatches(user, credentials.password())) {
                throw Api.error(401, "invalid_credentials");
            }
            return Api.response(200, auth.issueSession(user, "password"));
        });
    }

    @PostMapping("/v1/auth/logout")
    public ResponseEntity<Object> logout(HttpServletRequest request) {
        auth.user(request);
        store.collection("sessions").deleteOne(new Document("_id", Api.digest(Api.bearer(request, "usr_"))));
        return Api.response(204, null);
    }

    @PostMapping("/v1/auth/password")
    public ResponseEntity<Object> password(HttpServletRequest request) {
        Document user = auth.authenticate(request);
        Document session = auth.session(request);
        auth.allow(request, "password:" + user.getString("_id"), 10);
        Map<String, Object> input = Api.body(request, 4096, "current_password", "new_password");
        String current = Api.text(input, "current_password");
        String replacement = Api.text(input, "new_password");
        int length = AuthService.byteLength(replacement);
        if (length < 12 || length > 72 || AuthService.byteLength(current) > 72) {
            throw Api.error(400, "invalid_password_format");
        }
        return auth.withKdf(() -> {
            Date created = session.getDate("created_at");
            boolean freshGoogle = "google".equals(session.getString("method")) && Objects.nonNull(created)
                    && !created.toInstant().isBefore(Instant.now().minusSeconds(600));
            if (!freshGoogle && !auth.passwordMatches(user, current)) {
                throw Api.error(401, "password_or_recent_google_login_required");
            }
            long version = AuthService.authVersion(user);
            Document filter = new Document("_id", user.getString("_id"));
            if (version == 0) {
                filter.append("$or", List.of(new Document("auth_version", 0),
                        new Document("auth_version", new Document("$exists", false))));
            } else {
                filter.append("auth_version", version);
            }
            long matched = store.collection("users").updateOne(filter,
                    new Document("$set", new Document("password_hash", AuthService.hashPassword(replacement)))
                            .append("$inc", new Document("auth_version", 1L))).getMatchedCount();
            if (matched != 1) {
                throw Api.error(409, "account_changed_sign_in_again");
            }
            user.put("auth_version", version + 1);
            return Api.response(200, auth.issueSession(user, "password"));
        });
    }

    @PostMapping("/v1/auth/google/challenge")
    public ResponseEntity<Object> googleChallenge(HttpServletRequest request) {
        google.requireConfigured();
        auth.allowAuth(request);
        String nonce = Api.secret("google_");
        Instant expires = Instant.now().plusSeconds(300);
        store.collection("google_challenges").insertOne(new Document("_id", Api.digest(nonce))
                .append("expires_at", Date.from(expires)));
        return Api.response(200, Map.of("nonce", nonce, "expires_at", expires.toString(), "client_id", google.requireConfigured()));
    }

    @PostMapping("/v1/auth/google")
    public ResponseEntity<Object> googleLogin(HttpServletRequest request) {
        google.requireConfigured();
        auth.allowAuth(request);
        Map<String, Object> input = Api.body(request, 20 * 1024, "id_token", "nonce");
        String token = Api.text(input, "id_token");
        String nonce = Api.text(input, "nonce");
        if (token.isEmpty() || AuthService.byteLength(token) > 16 * 1024
                || !nonce.startsWith("google_") || AuthService.byteLength(nonce) > 128) {
            throw Api.error(400, "invalid_google_request");
        }
        GoogleIdentityVerifier.Identity identity = google.verify(token, nonce);
        Document challenge = store.collection("google_challenges").findOneAndDelete(new Document("_id", Api.digest(nonce))
                .append("expires_at", new Document("$gt", new Date())));
        if (Objects.isNull(challenge)) {
            throw Api.error(401, "google_challenge_expired_or_used");
        }
        return Api.response(200, auth.issueSession(googleAccount(identity), "google"));
    }

    Document googleAccount(GoogleIdentityVerifier.Identity identity) {
        Document user = store.collection("users").find(new Document("google_sub", identity.subject())).first();
        if (Objects.nonNull(user)) {
            return user;
        }
        try {
            if (identity.authoritative()) {
                return store.collection("users").findOneAndUpdate(new Document("email", identity.email())
                                .append("google_sub", new Document("$exists", false)),
                        new Document("$set", new Document("google_sub", identity.subject()))
                                .append("$setOnInsert", new Document("_id", Api.secret("user_")))
                                .append("$inc", new Document("auth_version", 1L)),
                        new FindOneAndUpdateOptions().upsert(true).returnDocument(ReturnDocument.AFTER));
            }
            user = new Document("_id", Api.secret("user_")).append("email", identity.email())
                    .append("google_sub", identity.subject()).append("auth_version", 0L);
            store.collection("users").insertOne(user);
            return user;
        } catch (MongoException exception) {
            if (exception.getCode() != 11000) {
                throw exception;
            }
            user = store.collection("users").find(new Document("google_sub", identity.subject())).first();
            if (Objects.nonNull(user)) {
                return user;
            }
            throw Api.error(409, identity.authoritative() ? "google_identity_conflict" : "email_ownership_verification_required");
        }
    }
}
