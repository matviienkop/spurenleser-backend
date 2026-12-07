package pl.pasha.spurenleser.backend;

import com.mongodb.client.ClientSession;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.bson.Document;

final class SettingsSnapshots {
    private static final Set<String> FIELDS = Set.of("snapshot", "revision", "part", "total", "chunk");

    private SettingsSnapshots() { }

    static long integer(Object value) {
        if (!(value instanceof Number number) || !Double.isFinite(number.doubleValue())
                || number.doubleValue() != number.longValue()) {
            throw new IllegalArgumentException("Expected settings integer");
        }
        return number.longValue();
    }

    static void validate(Map<?, ?> data) {
        long part = integer(data.get("part"));
        long total = integer(data.get("total"));
        long revision = integer(data.get("revision"));
        if (!data.keySet().equals(FIELDS) || !(data.get("snapshot") instanceof String snapshot)
                || !snapshot.matches("[0-9a-f]{64}") || revision < 0 || revision > 0xffffffffL
                || total < 1 || total > 24 || part < 0 || part >= total
                || !(data.get("chunk") instanceof String chunk) || !chunk.matches("(?:[0-9a-f]{2}){1,48}")
                || part < total - 1 && chunk.length() != 96) {
            throw new IllegalArgumentException("Invalid settings part");
        }
    }

    static long revision(String result) {
        if (Objects.isNull(result) || !result.startsWith("OK settings=1 ")
                || result.getBytes(StandardCharsets.UTF_8).length > 1024) {
            return -1;
        }
        long revision = -1;
        for (String token : result.split(" ")) {
            if (token.startsWith("rev=")) {
                if (revision >= 0 || !token.matches("rev=[0-9]{1,10}")) {
                    return -1;
                }
                revision = Long.parseLong(token.substring(4));
            }
        }
        return revision <= 0xffffffffL ? revision : -1;
    }

    static Document assemble(List<Document> events) {
        if (events.isEmpty() || events.size() > 1024) {
            return null;
        }
        try {
            Document first = events.getFirst().get("data", Document.class);
            validate(first);
            int total = (int) integer(first.get("total"));
            long revision = integer(first.get("revision"));
            String snapshot = first.getString("snapshot");
            String[] chunks = new String[total];
            Date received = events.getFirst().getDate("received_at");
            for (Document event : events) {
                Document data = event.get("data", Document.class);
                validate(data);
                int part = (int) integer(data.get("part"));
                if (integer(data.get("total")) != total || integer(data.get("revision")) != revision
                        || !snapshot.equals(data.getString("snapshot"))
                        || Objects.nonNull(chunks[part]) && !chunks[part].equals(data.getString("chunk"))) {
                    return null;
                }
                chunks[part] = data.getString("chunk");
                if (event.getDate("received_at").after(received)) {
                    received = event.getDate("received_at");
                }
            }
            if (Arrays.stream(chunks).anyMatch(Objects::isNull)) {
                return null;
            }
            byte[] bytes = HexFormat.of().parseHex(String.join("", chunks));
            if (bytes.length > 1024 || !snapshot.equals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)))) {
                return null;
            }
            String result = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            if (revision(result) != revision) {
                return null;
            }
            return new Document("result", result).append("revision", revision).append("snapshot", snapshot).append("received_at", received);
        } catch (IllegalArgumentException | CharacterCodingException exception) {
            return null;
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
    }

    static void ingest(Store store, ClientSession session, Document identity, Collection<Document> batch) {
        Set<String> snapshots = new java.util.HashSet<>();
        for (Document event : batch) {
            if ("settings_part".equals(event.getString("type"))) {
                snapshots.add(event.get("data", Document.class).getString("snapshot"));
            }
        }
        for (String snapshot : snapshots) {
            List<Document> parts = store.collection("events").find(session, new Document("device", identity.get("_id"))
                    .append("type", "settings_part").append("data.snapshot", snapshot)).limit(1025).into(new ArrayList<>());
            Document settings = assemble(parts);
            if (Objects.nonNull(settings)) {
                persist(store, session, identity, settings);
            }
        }
    }

    static boolean newerOrEqual(Document candidate, Document current) {
        if (Objects.isNull(current)) {
            return true;
        }
        long proposed = revision(candidate.getString("result"));
        long confirmed = revision(current.getString("result"));
        if (proposed != confirmed) {
            return proposed > confirmed;
        }
        Date received = candidate.getDate("received_at");
        Date previous = current.getDate("received_at");
        return Objects.isNull(received) || Objects.isNull(previous) || !received.before(previous);
    }

    static void persist(Store store, ClientSession session, Document identity, Document settings) {
        for (int attempt = 0; attempt < 3; attempt++) {
            Document device = Objects.isNull(session) ? store.collection("devices").find(identity).first()
                    : store.collection("devices").find(session, identity).first();
            if (Objects.isNull(device)) {
                return;
            }
            Document current = device.get("settings", Document.class);
            if (!newerOrEqual(settings, current)) {
                return;
            }
            Document filter = new Document(identity).append("settings", current);
            Document update = new Document("$set", new Document("settings", settings));
            long matched = Objects.isNull(session) ? store.collection("devices").updateOne(filter, update).getMatchedCount()
                    : store.collection("devices").updateOne(session, filter, update).getMatchedCount();
            if (matched > 0) {
                return;
            }
        }
    }
}
