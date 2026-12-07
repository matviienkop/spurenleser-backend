package pl.pasha.spurenleser.backend;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.mongodb.MongoException;
import com.mongodb.client.ClientSession;
import com.mongodb.client.model.UpdateOneModel;
import com.mongodb.client.model.UpdateOptions;
import com.mongodb.client.model.WriteModel;
import jakarta.servlet.http.HttpServletRequest;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.DateTimeException;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.temporal.ChronoField;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.bson.Document;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public final class TelemetryController {
    private static final ObjectMapper JSON = new ObjectMapper().enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private static final Set<String> EVENT_FIELDS = Set.of("v", "device", "boot", "seq", "uptime_ms", "utc", "source", "type", "data");
    private static final DateTimeFormatter MODEM_TIME = new DateTimeFormatterBuilder()
            .appendPattern("uuuuMMddHHmmss").optionalStart()
            .appendFraction(ChronoField.NANO_OF_SECOND, 0, 9, true).optionalEnd().toFormatter().withResolverStyle(java.time.format.ResolverStyle.STRICT);
    private final Store store;
    private final AuthService auth;

    public TelemetryController(Store store, AuthService auth) {
        this.store = store;
        this.auth = auth;
    }

    @PostMapping("/v1/telemetry")
    public ResponseEntity<Object> ingest(HttpServletRequest request) {
        Document device = auth.device(request);
        Map<String, Object> input = Api.body(request, 256 * 1024, "events");
        Object raw = input.get("events");
        if (!(raw instanceof List<?> rows) || rows.isEmpty() || rows.size() > 100) {
            throw Api.error(400, "batch_size_1_to_100");
        }
        Instant now = Instant.now();
        Map<String, Document> events = new LinkedHashMap<>();
        for (Object row : rows) {
            if (!(row instanceof Map<?, ?> values)) {
                throw Api.error(400, "invalid_json");
            }
            for (Object key : values.keySet()) {
                if (!EVENT_FIELDS.contains(key)) {
                    throw Api.error(400, "invalid_json");
                }
            }
            Document event = normalize(values, device.getString("_id"), now);
            Document previous = events.putIfAbsent(event.getString("_id"), event);
            if (Objects.nonNull(previous) && !Objects.equals(previous.get("hash"), event.get("hash"))) {
                throw Api.error(409, "event_identity_conflict");
            }
        }
        List<WriteModel<Document>> writes = new ArrayList<>();
        for (Document event : events.values()) {
            writes.add(new UpdateOneModel<>(new Document("_id", event.get("_id")).append("hash", event.get("hash")),
                    new Document("$setOnInsert", event), new UpdateOptions().upsert(true)));
        }
        try (ClientSession session = store.client.startSession()) {
            session.withTransaction(() -> {
                Document filter = new Document("_id", device.get("_id"))
                        .append("token_hash", device.get("token_hash")).append("deleting", new Document("$ne", true));
                if (store.collection("devices").updateOne(session, filter,
                        new Document("$inc", new Document("write_revision", 1))).getMatchedCount() == 0) {
                    throw Api.error(401, "device_authentication_required");
                }
                store.collection("events").bulkWrite(session, writes);
                SettingsSnapshots.ingest(store, session, filter, events.values());
                return true;
            });
        } catch (MongoException exception) {
            if (exception.getCode() == 11000 || exception instanceof com.mongodb.MongoBulkWriteException bulk
                    && bulk.getWriteErrors().stream().anyMatch(error -> error.getCode() == 11000)) {
                throw Api.error(409, "event_identity_conflict");
            }
            throw exception;
        }
        return Api.response(200, Map.of("accepted", new ArrayList<>(events.keySet())));
    }

    static Document normalize(Map<?, ?> values, String device, Instant now) {
        try {
            if (envelopeInteger(values.get("v")) != 1 || !device.equals(values.get("device"))
                    || !(values.get("boot") instanceof String boot) || !boot.matches("[0-9a-f]{32}")
                    || !(values.get("source") instanceof String source) || !source.matches("[a-z][a-z0-9_]{0,31}")
                    || !(values.get("type") instanceof String type) || !type.matches("[a-z][a-z0-9_]{0,31}")
                    || !(values.get("data") instanceof Map<?, ?> data)) {
                throw new IllegalArgumentException();
            }
            long sequence = envelopeInteger(values.get("seq"));
            long uptime = envelopeInteger(values.get("uptime_ms"));
            if (sequence < 0 || uptime < 0 || Api.json(data).getBytes(StandardCharsets.UTF_8).length > 8192) {
                throw new IllegalArgumentException();
            }
            Instant recorded = null;
            Object utc = values.get("utc");
            if (Objects.nonNull(utc)) {
                if (!(utc instanceof String timestamp)) {
                    throw new IllegalArgumentException();
                }
                recorded = eventTime(timestamp);
                if (recorded.isBefore(Instant.parse("2000-01-01T00:00:00Z")) || recorded.isAfter(now.plusSeconds(300))) {
                    throw new IllegalArgumentException();
                }
            }
            if (type.equals("settings_part")) {
                SettingsSnapshots.validate(data);
            }
            if (type.equals("sms_part")) {
                long part = Api.number(data.get("part"));
                long total = Api.number(data.get("total"));
                if (!(data.get("message_id") instanceof String id) || !id.matches("[0-9a-f]{64}")
                        || part < 0 || total < 1 || total > 5 || part >= total
                        || !(data.get("pdu") instanceof String pdu) || !pdu.matches("[0-9A-F]{2,120}") || pdu.length() % 2 != 0) {
                    throw new IllegalArgumentException();
                }
            }
            if (type.equals("position")) {
                if (Objects.isNull(recorded) || !Boolean.TRUE.equals(data.get("valid"))
                        || !(data.get("latitude") instanceof Number latitude) || !(data.get("longitude") instanceof Number longitude)
                        || !Double.isFinite(latitude.doubleValue()) || !Double.isFinite(longitude.doubleValue())
                        || Math.abs(latitude.doubleValue()) > 90 || Math.abs(longitude.doubleValue()) > 180) {
                    throw new IllegalArgumentException();
                }
            }
            Map<String, Object> canonical = new LinkedHashMap<>();
            canonical.put("v", 1);
            canonical.put("device", device);
            canonical.put("boot", boot);
            canonical.put("seq", sequence);
            canonical.put("uptime_ms", uptime);
            canonical.put("utc", utc);
            canonical.put("source", source);
            canonical.put("type", type);
            canonical.put("data", data);
            return new Document("_id", device + ":" + boot + ":" + sequence).append("hash", Api.eventHash(canonical))
                    .append("v", 1).append("device", device).append("boot", boot).append("seq", sequence)
                    .append("uptime_ms", uptime).append("recorded_at", Objects.isNull(recorded) ? null : Date.from(recorded))
                    .append("received_at", Date.from(now)).append("source", source).append("type", type).append("data", bsonData(data));
        } catch (IllegalArgumentException | DateTimeException exception) {
            throw Api.error(400, "invalid_event");
        }
    }

    private static Object bsonData(Object value) {
        if (value instanceof Number number) {
            double converted = number.doubleValue();
            if (!Double.isFinite(converted)) {
                throw new IllegalArgumentException("Nonfinite event data");
            }
            return converted;
        }
        if (value instanceof Map<?, ?> map) {
            Document converted = new Document();
            map.forEach((key, item) -> converted.put((String) key, bsonData(item)));
            return converted;
        }
        if (value instanceof List<?> list) {
            return list.stream().map(TelemetryController::bsonData).toList();
        }
        return value;
    }

    private static long envelopeInteger(Object value) {
        if (!(value instanceof Integer) && !(value instanceof Long) && !(value instanceof BigInteger)) {
            throw new IllegalArgumentException("Expected JSON integer");
        }
        return Api.number(value);
    }

    static Instant eventTime(String value) {
        try {
            return Instant.parse(value).truncatedTo(ChronoUnit.MILLIS);
        } catch (java.time.format.DateTimeParseException exception) {
            return LocalDateTime.parse(value, MODEM_TIME).toInstant(ZoneOffset.UTC).truncatedTo(ChronoUnit.MILLIS);
        }
    }

    static Document publicEvent(Document event) {
        Document result = new Document(event);
        result.put("event_id", result.remove("_id"));
        result.remove("hash");
        return result;
    }

    @GetMapping("/v1/devices/{device}/position")
    public ResponseEntity<Object> position(HttpServletRequest request, @PathVariable String device) {
        return latest(request, device, "position", new Document("recorded_at", -1).append("boot", -1).append("seq", -1));
    }

    @GetMapping("/v1/devices/{device}/battery")
    public ResponseEntity<Object> battery(HttpServletRequest request, @PathVariable String device) {
        return latest(request, device, "battery", new Document("recorded_at", -1).append("received_at", -1).append("seq", -1));
    }

    private ResponseEntity<Object> latest(HttpServletRequest request, String device, String type, Document sort) {
        auth.owned(request, device);
        Document event = store.collection("events").find(new Document("device", device).append("type", type)).sort(sort).first();
        if (Objects.isNull(event)) {
            throw Api.error(404, type + "_not_found");
        }
        return Api.response(200, publicEvent(event));
    }

    @GetMapping("/v1/devices/{device}/history")
    public ResponseEntity<Object> history(HttpServletRequest request, @PathVariable String device) {
        auth.owned(request, device);
        Instant from;
        Instant to;
        try {
            from = Instant.parse(request.getParameter("from"));
            to = Instant.parse(request.getParameter("to"));
            if (!to.isAfter(from) || to.isAfter(from.plus(31, ChronoUnit.DAYS))) {
                throw new IllegalArgumentException();
            }
        } catch (RuntimeException exception) {
            throw Api.error(400, "invalid_range_max_31_days");
        }
        int limit = 500;
        String requestedLimit = request.getParameter("limit");
        if (Objects.nonNull(requestedLimit) && !requestedLimit.isEmpty()) {
            try {
                limit = Integer.parseInt(requestedLimit);
                if (limit < 1 || limit > 1000) {
                    throw new IllegalArgumentException();
                }
            } catch (IllegalArgumentException exception) {
                throw Api.error(400, "invalid_limit");
            }
        }
        Document filter = new Document("device", device).append("type", "position")
                .append("recorded_at", new Document("$gte", Date.from(from)).append("$lt", Date.from(to)));
        String cursor = request.getParameter("cursor");
        if (Objects.nonNull(cursor) && !cursor.isEmpty()) {
            try {
                if (cursor.length() > 1024 || cursor.contains("=")) {
                    throw new IllegalArgumentException();
                }
                Map<String, Object> decoded = JSON.readValue(Base64.getUrlDecoder().decode(cursor), new TypeReference<>() { });
                String boot = Api.text(decoded, "boot");
                long sequence = decoded.containsKey("seq") ? Api.number(decoded.get("seq")) : 0;
                Instant at = Instant.parse(Api.text(decoded, "at"));
                if (!device.equals(decoded.get("device")) || !boot.matches("[0-9a-f]{32}") || sequence < 0
                        || at.equals(Instant.parse("0001-01-01T00:00:00Z"))) {
                    throw new IllegalArgumentException();
                }
                filter.append("$or", List.of(new Document("recorded_at", new Document("$gt", Date.from(at))),
                        new Document("recorded_at", Date.from(at)).append("boot", new Document("$gt", boot)),
                        new Document("recorded_at", Date.from(at)).append("boot", boot).append("seq", new Document("$gt", sequence))));
            } catch (Exception exception) {
                throw Api.error(400, "invalid_cursor");
            }
        }
        List<Document> items = store.collection("events").find(filter)
                .sort(new Document("recorded_at", 1).append("boot", 1).append("seq", 1)).limit(limit + 1).into(new ArrayList<>());
        String next = "";
        if (items.size() > limit) {
            items = new ArrayList<>(items.subList(0, limit));
            Document last = items.getLast();
            Map<String, Object> nextCursor = Map.of("device", device, "at", last.getDate("recorded_at").toInstant().toString(),
                    "boot", last.getString("boot"), "seq", last.get("seq"));
            next = Base64.getUrlEncoder().withoutPadding().encodeToString(Api.json(nextCursor).getBytes(StandardCharsets.UTF_8));
        }
        return Api.response(200, Map.of("events", items.stream().map(TelemetryController::publicEvent).toList(), "next_cursor", next));
    }

    @DeleteMapping("/v1/devices/{device}")
    public ResponseEntity<Object> delete(HttpServletRequest request, @PathVariable String device) {
        String user = auth.user(request);
        Document filter = new Document("_id", device).append("owner_id", user);
        if (store.collection("devices").updateOne(filter,
                new Document("$set", new Document("deleting", true)).append("$inc", new Document("write_revision", 1))).getMatchedCount() == 0) {
            throw Api.error(404, "device_not_found");
        }
        for (String collection : List.of("events", "device_challenges")) {
            store.collection(collection).deleteMany(new Document("device", device));
        }
        store.collection("devices").deleteOne(filter.append("deleting", true));
        return Api.response(204, null);
    }
}
