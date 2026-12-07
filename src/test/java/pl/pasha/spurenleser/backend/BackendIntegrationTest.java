package pl.pasha.spurenleser.backend;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoClients;
import com.mongodb.client.MongoDatabase;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.bson.Document;
import org.bson.types.Binary;
import org.bson.types.ObjectId;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"server.address=127.0.0.1", "GOOGLE_CLIENT_ID=", "TRUSTED_PROXY_IP=192.0.2.254"})
@EnabledIfEnvironmentVariable(named = "TRACKER_TEST_MONGO_URI", matches = ".+")
class BackendIntegrationTest {
    private static final String DATABASE = "tracker_java_contract_" + UUID.randomUUID().toString().replace("-", "");
    private static final String OWNER = "usr_contract_owner";
    private static final String OTHER = "usr_contract_other";
    private static final String PASSWORD = "contract-password-12345";
    private static final String BOOT = "0123456789abcdef0123456789abcdef";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private static MongoClient mongo;
    private static MongoDatabase database;
    private static String passwordHash;

    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("MONGO_URI", () -> System.getenv("TRACKER_TEST_MONGO_URI"));
        registry.add("MONGO_DATABASE", () -> DATABASE);
    }

    @BeforeAll
    static void openDatabase() {
        mongo = MongoClients.create(System.getenv("TRACKER_TEST_MONGO_URI"));
        database = mongo.getDatabase(DATABASE);
        passwordHash = BCrypt.hashpw(PASSWORD, BCrypt.gensalt(12));
    }

    @AfterAll
    static void cleanDatabase() {
        database.drop();
        mongo.close();
        HTTP.close();
    }

    @BeforeEach
    void seedGoCompatibleAccounts() {
        for (String collection : database.listCollectionNames()) {
            database.getCollection(collection).deleteMany(new Document());
        }
        database.getCollection("users").insertOne(new Document("_id", "user_contract_owner")
                .append("email", "owner@example.test")
                .append("password_hash", new Binary(passwordHash.getBytes(StandardCharsets.UTF_8))));
        database.getCollection("users").insertOne(new Document("_id", "user_contract_other")
                .append("email", "other@example.test").append("auth_version", 1L)
                .append("password_hash", new Binary(passwordHash.getBytes(StandardCharsets.UTF_8))));
        legacySession(OWNER, "user_contract_owner", 0L);
        legacySession(OTHER, "user_contract_other", 1L);
    }

    @Test
    void existingGoAccountsSessionsAndPasswordRevocationRemainCompatible() throws Exception {
        call(200, "GET", "/v1/devices", OWNER, null);
        Map<String, Object> login = call(200, "POST", "/v1/auth/login", "",
                Map.of("email", " OWNER@example.test ", "password", PASSWORD));
        assertEquals("user_contract_owner", login.get("user_id"));
        String token = (String) login.get("access_token");
        call(401, "POST", "/v1/auth/password", token, Map.of("new_password", "replacement-password-123"));
        Map<String, Object> changed = call(200, "POST", "/v1/auth/password", token,
                Map.of("current_password", PASSWORD, "new_password", "replacement-password-123"));
        call(401, "GET", "/v1/devices", OWNER, null);
        call(401, "GET", "/v1/devices", token, null);
        call(200, "GET", "/v1/devices", (String) changed.get("access_token"), null);
        call(401, "POST", "/v1/auth/login", "", Map.of("email", "owner@example.test", "password", PASSWORD));
        Document account = database.getCollection("users").find(new Document("_id", "user_contract_owner")).first();
        assertNotNull(account);
        assertTrue(account.get("password_hash") instanceof Binary);
        String newHash = new String(((Binary) account.get("password_hash")).getData(), StandardCharsets.UTF_8);
        assertTrue(BCrypt.checkpw("replacement-password-123", newHash));
        call(204, "POST", "/v1/auth/logout", (String) changed.get("access_token"), null);
        call(401, "GET", "/v1/devices", (String) changed.get("access_token"), null);
        database.getCollection("sessions").updateOne(new Document("_id", digest(OTHER)),
                new Document("$set", new Document("expires_at", Date.from(Instant.now().minusSeconds(1)))));
        call(401, "GET", "/v1/devices", OTHER, null);
    }

    @Test
    void registrationAndJsonContractArePreserved() throws Exception {
        call(200, "GET", "/healthz", "", null);
        call(200, "GET", "/readyz", "", null);
        Map<String, Object> credentials = Map.of("email", "new@example.test", "password", PASSWORD);
        call(201, "POST", "/v1/auth/register", "", credentials);
        call(409, "POST", "/v1/auth/register", "", credentials);
        call(200, "POST", "/v1/auth/login", "", credentials);
        call(401, "POST", "/v1/auth/login", "",
                Map.of("email", "new@example.test", "password", "wrong-password-12345"));
        call(400, "POST", "/v1/auth/register", "",
                Map.of("email", "bad", "password", PASSWORD));
        call(400, "POST", "/v1/auth/register", "",
                Map.of("email", "valid@example.test", "password", PASSWORD, "unexpected", true));
        HttpRequest request = HttpRequest.newBuilder(uri("/v1/auth/login"))
                .header("Content-Type", "text/plain").POST(HttpRequest.BodyPublishers.ofString("{}"))
                .build();
        assertEquals(415, HTTP.send(request, HttpResponse.BodyHandlers.ofString()).statusCode());
        HttpRequest multiple = HttpRequest.newBuilder(uri("/v1/auth/login"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{} {}"))
                .build();
        assertEquals(400, HTTP.send(multiple, HttpResponse.BodyHandlers.ofString()).statusCode());
    }

    @Test
    void atomicClaimAndBluetoothProofAreAccountScoped() throws Exception {
        Provisioned device = provision("000000000001");
        call(403, "POST", "/v1/telemetry", device.token(), batch(position(device.id(), 1, Instant.now().minusSeconds(60))));
        call(409, "POST", "/v1/devices/claim", OWNER,
                Map.of("device_id", device.id(), "claim_code", "wrong", "name", "Tracker"));
        List<Integer> statuses = concurrent(List.of(
                () -> request("POST", "/v1/devices/claim", OWNER, claimBody(device)).statusCode(),
                () -> request("POST", "/v1/devices/claim", OTHER, claimBody(device)).statusCode()));
        assertEquals(1, statuses.stream().filter(status -> status == 200).count());
        assertEquals(1, statuses.stream().filter(status -> status == 409).count());

        Provisioned bluetooth = provision("000000000002");
        String challenge = (String) call(200, "POST", "/v1/devices/challenge", OWNER,
                Map.of("device_id", bluetooth.id())).get("challenge");
        Map<String, Object> proof = new HashMap<>(Map.of("device_id", bluetooth.id(), "challenge", challenge,
                "proof", proof(bluetooth.token(), challenge), "name", "BLE tracker", "sim_phone", "+12025550123"));
        call(409, "POST", "/v1/devices/claim-bluetooth", OTHER, proof);
        String correctProof = (String) proof.put("proof", "0".repeat(64));
        call(403, "POST", "/v1/devices/claim-bluetooth", OWNER, proof);
        proof.put("proof", correctProof);
        assertEquals("+12025550123", call(200, "POST", "/v1/devices/claim-bluetooth", OWNER, proof).get("sim_phone"));
        call(200, "POST", "/v1/devices/claim-bluetooth", OWNER, proof);
        database.getCollection("device_challenges").updateOne(new Document("_id", challenge),
                new Document("$set", new Document("expires_at", Date.from(Instant.now().minusSeconds(1)))));
        call(409, "POST", "/v1/devices/claim-bluetooth", OWNER, proof);
        Map<String, Object> owned = call(200, "GET", "/v1/devices", OWNER, null);
        for (Map<String, Object> listed : maps(owned.get("devices"))) {
            assertFalse(listed.containsKey("token_hash") || listed.containsKey("claim_hash") || listed.containsKey("owner_id"));
        }
    }

    @Test
    void ownerCanRenameDeviceWithoutChangingIdentityOrTelemetry() throws Exception {
        Provisioned device = ownedDevice("000000000001");
        String path = "/v1/devices/" + device.id();
        call(200, "POST", "/v1/telemetry", device.token(), batch(position(device.id(), 1, Instant.now().minusSeconds(1))));

        Map<String, Object> input = Map.of("name", "  " + "é".repeat(50) + "  ");
        Map<String, Object> renamed = call(200, "POST", path + "/name", OWNER, input);
        assertEquals(device.id(), renamed.get("id"));
        assertEquals("é".repeat(50), renamed.get("name"));
        assertFalse(renamed.containsKey("token_hash") || renamed.containsKey("owner_id"));
        assertEquals(renamed, maps(call(200, "GET", "/v1/devices", OWNER, null).get("devices")).getFirst());
        assertEquals(1L, ((Number) call(200, "GET", path + "/position", OWNER, null).get("seq")).longValue());
        call(200, "POST", "/v1/telemetry", device.token(), batch(position(device.id(), 2, Instant.now().minusSeconds(1))));
    }

    @Test
    void rejectsInvalidAndUnauthorizedDeviceRenames() throws Exception {
        Provisioned device = ownedDevice("000000000001");
        String path = "/v1/devices/" + device.id() + "/name";
        Map<String, Object> input = Map.of("name", "Changed");
        call(401, "POST", path, device.token(), input);
        call(404, "POST", path, OTHER, input);
        call(404, "POST", "/v1/devices/000000000002/name", OWNER, input);
        call(400, "POST", path, OWNER, Map.of("name", "   "));
        call(400, "POST", path, OWNER, Map.of("name", "x".repeat(101)));
        call(400, "POST", path, OWNER, Map.of("name", "é".repeat(51)));
        assertEquals("Contract tracker", maps(call(200, "GET", "/v1/devices", OWNER, null).get("devices")).getFirst().get("name"));
        database.getCollection("devices").updateOne(new Document("_id", device.id()),
                new Document("$set", new Document("deleting", true)));
        call(404, "POST", path, OWNER, input);
    }

    @Test
    void telemetryDeduplicatesAndPagesByEventTimeWithTenantIsolation() throws Exception {
        Provisioned device = ownedDevice("000000000001");
        Provisioned other = provision("000000000002");
        call(200, "POST", "/v1/devices/claim", OTHER, claimBody(other));
        Instant recent = Instant.now().minusSeconds(3600).truncatedTo(ChronoUnit.MILLIS);
        Map<String, Object> event = position(device.id(), 1, recent);
        call(401, "POST", "/v1/telemetry", OWNER, batch(event));
        call(401, "GET", "/v1/devices", device.token(), null);
        call(400, "POST", "/v1/telemetry", other.token(), batch(event));
        call(404, "GET", "/v1/devices/" + device.id() + "/position", OTHER, null);
        call(200, "POST", "/v1/telemetry", device.token(), batch(event, event));
        Map<String, Object> changed = position(device.id(), 1, recent);
        map(changed.get("data")).put("latitude", 51.0);
        call(409, "POST", "/v1/telemetry", device.token(), batch(changed));
        call(200, "POST", "/v1/telemetry", device.token(), batch(position(device.id(), 2, recent.minusSeconds(7200))));
        call(200, "POST", "/v1/telemetry", device.token(), batch(position(device.id(), 3, recent)));
        assertEquals(3L, ((Number) call(200, "GET", "/v1/devices/" + device.id() + "/position", OWNER, null).get("seq")).longValue());
        String range = "/v1/devices/" + device.id() + "/history?from=" + encode(recent.minusSeconds(10000).toString())
                + "&to=" + encode(Instant.now().toString()) + "&limit=1";
        List<Long> sequences = new ArrayList<>();
        String cursor = "";
        for (int page = 0; page < 4; page++) {
            Map<String, Object> result = call(200, "GET", range + "&cursor=" + encode(cursor), OWNER, null);
            for (Map<String, Object> row : maps(result.get("events"))) {
                sequences.add(((Number) row.get("seq")).longValue());
            }
            cursor = (String) result.get("next_cursor");
            if (cursor.isEmpty()) {
                break;
            }
        }
        assertEquals(List.of(2L, 1L, 3L), sequences);
        call(400, "GET", "/v1/devices/" + device.id() + "/history?from=bad", OWNER, null);
        Map<String, Object> invalid = position(device.id(), 5, recent);
        map(invalid.get("data")).put("latitude", 100.0);
        call(400, "POST", "/v1/telemetry", device.token(), batch(position(device.id(), 6, recent), invalid));
        assertEquals(0, database.getCollection("events").countDocuments(new Document("seq", 6L)));
        Map<String, Object> replay = position(device.id(), 4, recent);
        List<Callable<Integer>> attempts = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            attempts.add(() -> request("POST", "/v1/telemetry", device.token(), batch(replay)).statusCode());
        }
        assertTrue(concurrent(attempts).stream().allMatch(status -> status == 200));
        assertEquals(1, database.getCollection("events").countDocuments(new Document("_id", eventId(device.id(), 4))));
    }

    @Test
    void replayOfExistingGoEventUsesTheSameCanonicalHash() throws Exception {
        Provisioned device = ownedDevice("000000000001");
        Instant recorded = Instant.parse("2026-12-03T12:34:56.123Z");
        Map<String, Object> event = position(device.id(), 1, recorded);
        map(event.get("data")).put("diagnostic", Map.of("html", "<>&\u2028", "small", 1e-7, "huge", 1e21, "voltage", 12.5));
        Document existing = new Document("_id", eventId(device.id(), 1))
                .append("hash", "c61858fd1ab30d310754e34e61ed6dca637e6f3945aa6bca61c50e5c01681537")
                .append("v", 1).append("device", device.id()).append("boot", BOOT).append("seq", 1L)
                .append("uptime_ms", 10000L).append("recorded_at", Date.from(recorded))
                .append("received_at", Date.from(Instant.now().minusSeconds(60)))
                .append("source", "gnss").append("type", "position").append("data", new Document(map(event.get("data"))));
        database.getCollection("events").insertOne(existing);
        call(200, "POST", "/v1/telemetry", device.token(), batch(event));
        assertEquals(1, database.getCollection("events").countDocuments(new Document("_id", eventId(device.id(), 1))));
        Map<String, Object> latest = call(200, "GET", "/v1/devices/" + device.id() + "/position", OWNER, null);
        assertEquals("<>&\u2028", map(map(latest.get("data")).get("diagnostic")).get("html"));
        assertEquals(recorded, Instant.parse((String) latest.get("recorded_at")));
        assertFalse(latest.containsKey("hash") || latest.containsKey("_id"));
    }

    @Test
    void batteryWithoutGpsIsDurableAndOwnerScoped() throws Exception {
        Provisioned device = ownedDevice("000000000001");
        String path = "/v1/devices/" + device.id() + "/battery";
        call(404, "GET", path, OWNER, null);
        Map<String, Object> battery = position(device.id(), 900, Instant.now().minusSeconds(60));
        battery.put("type", "battery");
        battery.put("source", "device");
        battery.put("utc", null);
        battery.put("data", Map.of("battery_mv", 3850, "battery_percent", 60, "cycle_seconds", 300, "fix", false));
        call(200, "POST", "/v1/telemetry", device.token(), batch(battery));
        call(200, "POST", "/v1/telemetry", device.token(), batch(battery));
        call(401, "GET", path, "", null);
        call(401, "GET", path, device.token(), null);
        call(404, "GET", path, OTHER, null);
        Map<String, Object> data = map(call(200, "GET", path, OWNER, null).get("data"));
        assertEquals(60, ((Number) data.get("battery_percent")).intValue());
        assertEquals(3850, ((Number) data.get("battery_mv")).intValue());
    }

    @Test
    void queuedCommandsKeepProofOfExecutionAndRedactSecrets() throws Exception {
        Provisioned device = ownedDevice("000000000001");
        String path = "/v1/devices/" + device.id() + "/commands";
        call(401, "GET", "/v1/device/commands/next", OWNER, null);
        call(409, "POST", path, OTHER, Map.of("text", "STATUS"));
        for (String text : List.of("GET BLEKEY", "SET RECORD_INTERVAL 300", "SET SEND_INTERVAL 900", "SET BT OFF RECORD_INTERVAL 300")) {
            call(400, "POST", path, OWNER, Map.of("text", text));
        }
        String obsoleteId = new ObjectId().toHexString();
        database.getCollection("devices").updateOne(new Document("_id", device.id()),
                new Document("$push", new Document("commands", new Document("id", obsoleteId)
                        .append("text", "SET RECORD_INTERVAL 15 PIN 87654321").append("state", "queued")
                        .append("created_at", new Date()))));
        call(204, "GET", "/v1/device/commands/next", device.token(), null);
        Map<String, Object> obsolete = maps(call(200, "GET", path, OWNER, null).get("commands")).getFirst();
        assertEquals("failed", obsolete.get("state"));
        assertFalse(((String) obsolete.get("text")).contains("87654321"));
        Map<String, Object> first = call(201, "POST", path, OWNER, Map.of("text", "GET SETTINGS"));
        assertEquals(first.get("id"), call(201, "POST", path, OWNER, Map.of("text", "GET SETTINGS")).get("id"));
        assertEquals(first.get("id"), call(200, "GET", "/v1/device/commands/next", device.token(), null).get("id"));
        assertEquals(first.get("id"), call(200, "GET", "/v1/device/commands/next", device.token(), null).get("id"));
        String result = "OK settings=1 rev=3 record=300 send=300 power=auto battery_percent=60";
        String firstAck = "/v1/device/commands/" + first.get("id") + "/result";
        call(204, "POST", firstAck, device.token(), Map.of("result", result));
        String text = "SET APN MyAPN APN_USER CaseUser APN_PASS SecretCase PIN 87654321";
        Map<String, Object> second = call(201, "POST", path, OWNER, Map.of("text", text));
        assertFalse(((String) second.get("text")).contains("SecretCase"));
        assertEquals(text, call(200, "GET", "/v1/device/commands/next", device.token(), null).get("text"));
        call(204, "POST", "/v1/device/commands/" + second.get("id") + "/result", device.token(), Map.of("result", result));
        call(204, "POST", firstAck, device.token(), Map.of("result", result));
        call(409, "POST", firstAck, device.token(), Map.of("result", "ERR DIFFERENT"));
        Map<String, Object> snapshot = map(call(200, "GET", path, OWNER, null).get("settings"));
        assertEquals(second.get("id"), snapshot.get("command_id"));
        assertEquals(result, snapshot.get("result"));
        Document stored = database.getCollection("devices").find(new Document("_id", device.id())).first();
        assertNotNull(stored);
        for (Document command : stored.getList("commands", Document.class)) {
            assertFalse(command.getString("text").contains("SecretCase") || command.getString("text").contains("87654321"));
        }
        call(404, "GET", path, OTHER, null);
    }

    @Test
    void settingsSnapshotsJoinAcrossBatchesAndNeverRevertToOlderCommand() throws Exception {
        Provisioned device = ownedDevice("000000000001");
        String path = "/v1/devices/" + device.id() + "/commands";
        Map<String, Object> command = call(201, "POST", path, OWNER, Map.of("text", "GET SETTINGS"));
        String previous = "OK settings=1 rev=4 record=300 send=300";
        database.getCollection("devices").updateOne(new Document("_id", device.id()),
                new Document("$set", new Document("settings", new Document("result", previous).append("received_at", new Date()))));
        String result = "OK settings=1 rev=5 record=30 send=120 bt=1 roaming=1 owner_set=1 pin_set=1 apn=internet pass_set=1";
        List<Map<String, Object>> parts = settingsEvents(device.id(), result, 5, 100);
        call(200, "POST", "/v1/telemetry", device.token(), batch(parts.getLast()));
        assertEquals(previous, map(call(200, "GET", path, OWNER, null).get("settings")).get("result"));
        call(200, "POST", "/v1/telemetry", device.token(), batch(parts.getLast()));
        call(200, "POST", "/v1/telemetry", device.token(), Map.of("events", parts.subList(0, parts.size() - 1)));
        assertEquals(result, map(call(200, "GET", path, OWNER, null).get("settings")).get("result"));
        call(204, "POST", "/v1/device/commands/" + command.get("id") + "/result", device.token(), Map.of("result", previous));
        assertEquals(result, map(call(200, "GET", path, OWNER, null).get("settings")).get("result"));
        call(200, "POST", "/v1/telemetry", device.token(), Map.of("events", settingsEvents(device.id(), previous, 4, 200)));
        assertEquals(result, map(call(200, "GET", path, OWNER, null).get("settings")).get("result"));
        List<Map<String, Object>> corrupt = settingsEvents(device.id(), "OK settings=1 rev=6 record=300", 6, 300);
        map(corrupt.getFirst().get("data")).put("chunk", "00");
        call(200, "POST", "/v1/telemetry", device.token(), Map.of("events", corrupt));
        assertEquals(result, map(call(200, "GET", path, OWNER, null).get("settings")).get("result"));
        assertEquals(parts.size() + 2, database.getCollection("events").countDocuments(new Document("device", device.id())));
    }

    private static List<Map<String, Object>> settingsEvents(String device, String result, long revision, long sequence) {
        byte[] bytes = result.getBytes(StandardCharsets.UTF_8);
        int total = (bytes.length + 47) / 48;
        List<Map<String, Object>> events = new ArrayList<>();
        for (int part = 0; part < total; part++) {
            Map<String, Object> event = position(device, sequence + part, Instant.now().minusSeconds(1));
            event.put("type", "settings_part");
            event.put("source", "config");
            event.put("data", new HashMap<>(Map.of("snapshot", digest(result), "revision", revision, "part", part,
                    "total", total, "chunk", HexFormat.of().formatHex(bytes, part * 48, Math.min(bytes.length, (part + 1) * 48)))));
            events.add(event);
        }
        return events;
    }

    @Test
    void smsFragmentsRemainPrivateAndDecodeAfterCompleteDelivery() throws Exception {
        Provisioned device = ownedDevice("000000000001");
        String pdu = "00000B912120550521F30008621220210000000C041F04400438043204350442";
        String messageId = digest(pdu);
        Map<String, Object> first = position(device.id(), 800, Instant.now().minusSeconds(60));
        first.put("type", "sms_part");
        first.put("source", "modem");
        first.put("utc", null);
        first.put("data", Map.of("message_id", messageId, "part", 0, "total", 2, "pdu", pdu.substring(0, 30)));
        call(200, "POST", "/v1/telemetry", device.token(), batch(first));
        String path = "/v1/devices/" + device.id() + "/sms";
        call(404, "GET", path, OTHER, null);
        assertEquals(false, maps(call(200, "GET", path, OWNER, null).get("messages")).getFirst().get("complete"));
        Map<String, Object> second = new HashMap<>(first);
        second.put("seq", 801);
        second.put("data", Map.of("message_id", messageId, "part", 1, "total", 2, "pdu", pdu.substring(30)));
        call(200, "POST", "/v1/telemetry", device.token(), batch(second));
        call(200, "POST", "/v1/telemetry", device.token(), batch(second));
        List<Map<String, Object>> messages = maps(call(200, "GET", path, OWNER, null).get("messages"));
        assertEquals(1, messages.size());
        assertEquals("Привет", messages.getFirst().get("text"));
        assertEquals("+12025550123", messages.getFirst().get("sender"));
        assertEquals(true, messages.getFirst().get("complete"));
    }

    @Test
    void deletionFencesConcurrentIngestionAndRevokesCredentials() throws Exception {
        Provisioned device = ownedDevice("000000000001");
        Map<String, Object> event = position(device.id(), 1, Instant.now().minusSeconds(60));
        call(200, "POST", "/v1/telemetry", device.token(), batch(event));
        call(201, "POST", "/v1/devices/" + device.id() + "/commands", OWNER, Map.of("text", "STATUS"));
        call(404, "DELETE", "/v1/devices/" + device.id(), OTHER, null);
        List<Callable<Integer>> attempts = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            attempts.add(() -> request("POST", "/v1/telemetry", device.token(), batch(event)).statusCode());
        }
        attempts.add(() -> request("DELETE", "/v1/devices/" + device.id(), OWNER, null).statusCode());
        List<Integer> statuses = concurrent(attempts);
        assertEquals(204, statuses.getLast());
        for (Integer status : statuses.subList(0, 8)) {
            assertTrue(status == 200 || status == 401, "ingestion raced deletion: " + status);
        }
        call(401, "POST", "/v1/telemetry", device.token(), batch(event));
        call(401, "GET", "/v1/device/commands/next", device.token(), null);
        assertEquals(0, database.getCollection("devices").countDocuments(new Document("_id", device.id())));
        assertEquals(0, database.getCollection("events").countDocuments(new Document("device", device.id())));
        assertEquals(0, database.getCollection("device_challenges").countDocuments(new Document("device", device.id())));
    }

    @Test
    void untrustedForwardedHeadersCannotBypassPersistentAuthenticationLimit() throws Exception {
        for (int i = 0; i < 30; i++) {
            assertEquals(400, forgedLogin(i).statusCode());
        }
        HttpResponse<String> limited = forgedLogin(31);
        assertEquals(429, limited.statusCode());
        assertTrue(limited.headers().firstValue("Retry-After").isPresent());
        assertTrue(limited.body().contains("rate_limited"));
    }

    private HttpResponse<String> forgedLogin(int client) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(uri("/v1/auth/login"))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-For", "192.0.2." + client)
                .header("X-Tracker-Client-IP", "192.0.2." + client)
                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                .build();
        return HTTP.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private static void legacySession(String token, String user, long version) {
        database.getCollection("sessions").insertOne(new Document("_id", digest(token))
                .append("user_id", user).append("auth_version", version).append("method", "password")
                .append("created_at", new Date()).append("expires_at", Date.from(Instant.now().plusSeconds(3600))));
    }

    private Provisioned provision(String id) {
        Provisioned result = new Provisioned(id, "dev_contract_" + id, "claim_contract_" + id);
        database.getCollection("devices").insertOne(new Document("_id", id).append("owner_id", "")
                .append("name", "").append("token_hash", digest(result.token()))
                .append("claim_hash", digest(result.claim())).append("created_at", new Date()));
        return result;
    }

    private Provisioned ownedDevice(String id) throws Exception {
        Provisioned result = provision(id);
        call(200, "POST", "/v1/devices/claim", OWNER, claimBody(result));
        return result;
    }

    private static Map<String, Object> claimBody(Provisioned device) {
        return Map.of("device_id", device.id(), "claim_code", device.claim(), "name", "Contract tracker");
    }

    private static Map<String, Object> position(String device, long seq, Instant instant) {
        Map<String, Object> event = new HashMap<>();
        event.put("v", 1);
        event.put("device", device);
        event.put("boot", BOOT);
        event.put("seq", seq);
        event.put("uptime_ms", seq * 10000);
        event.put("utc", instant.toString());
        event.put("source", "gnss");
        event.put("type", "position");
        event.put("data", new HashMap<>(Map.of("latitude", 50.0, "longitude", 20.0, "valid", true)));
        return event;
    }

    @SafeVarargs
    private static Map<String, Object> batch(Map<String, Object>... events) {
        return Map.of("events", List.of(events));
    }

    private HttpResponse<String> request(String method, String path, String token, Object body) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(uri(path)).timeout(Duration.ofSeconds(30))
                .header("Content-Type", "application/json");
        if (!token.isEmpty()) {
            request.header("Authorization", "Bearer " + token);
        }
        request.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body)));
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private Map<String, Object> call(int status, String method, String path, String token, Object body) throws Exception {
        HttpResponse<String> response = request(method, path, token, body);
        assertEquals(status, response.statusCode(), () -> method + " " + path + ": " + response.body());
        if (status == 204) {
            assertEquals("", response.body());
            return Map.of();
        }
        assertTrue(response.headers().firstValue("Cache-Control").orElse("").contains("no-store"));
        assertTrue(response.headers().firstValue("Content-Type").orElse("").startsWith("application/json"));
        Map<String, Object> result = JSON.readValue(response.body(), new TypeReference<>() { });
        if (status >= 400) {
            assertTrue(result.get("error") instanceof String);
        }
        return result;
    }

    private URI uri(String path) {
        return URI.create("http://127.0.0.1:" + port + path);
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static String eventId(String device, long seq) {
        return device + ":" + BOOT + ":" + seq;
    }

    private static String digest(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException error) {
            throw new IllegalStateException(error);
        }
    }

    private static String proof(String token, String challenge) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(HexFormat.of().parseHex(digest(token)), "HmacSHA256"));
        return HexFormat.of().formatHex(mac.doFinal(("spurtrak-claim\n" + challenge).getBytes(StandardCharsets.UTF_8)));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> maps(Object value) {
        return (List<Map<String, Object>>) value;
    }

    private static List<Integer> concurrent(List<Callable<Integer>> attempts) throws Exception {
        CountDownLatch start = new CountDownLatch(1);
        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<Integer>> futures = new ArrayList<>();
            for (Callable<Integer> attempt : attempts) {
                futures.add(executor.submit(() -> {
                    start.await();
                    return attempt.call();
                }));
            }
            start.countDown();
            List<Integer> statuses = new ArrayList<>();
            for (Future<Integer> future : futures) {
                statuses.add(future.get());
            }
            return statuses;
        }
    }

    private record Provisioned(String id, String token, String claim) { }
}
