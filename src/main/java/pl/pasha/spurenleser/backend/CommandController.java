package pl.pasha.spurenleser.backend;

import com.mongodb.client.ClientSession;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.bson.Document;
import org.bson.types.ObjectId;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public final class CommandController {
    private static final Set<String> READS = Set.of("STATUS", "LOC", "GET CONFIG", "GET NETWORK", "GET PHONES", "GET SETTINGS");
    private final Store store;
    private final AuthService auth;

    public CommandController(Store store, AuthService auth) {
        this.store = store;
        this.auth = auth;
    }

    static String normalize(String text) {
        String[] parts = words(text);
        if (parts.length == 0) {
            return "";
        }
        parts[0] = parts[0].toUpperCase(Locale.ROOT);
        if (parts[0].equals("GET") && parts.length == 2) {
            parts[1] = parts[1].toUpperCase(Locale.ROOT);
        }
        if (parts[0].equals("SET")) {
            for (int i = 1; i < parts.length; i += 2) {
                parts[i] = parts[i].toUpperCase(Locale.ROOT);
                if (i + 1 < parts.length && (parts[i].equals("BT") || parts[i].equals("ROAMING"))) {
                    parts[i + 1] = parts[i + 1].toUpperCase(Locale.ROOT);
                }
            }
        }
        return String.join(" ", parts);
    }

    private static String[] words(String text) {
        String stripped = text.strip();
        return stripped.isEmpty() ? new String[0] : stripped.split("(?U)\\s+");
    }

    static boolean valid(String text) {
        if (READS.contains(text)) {
            return true;
        }
        if (text.getBytes(StandardCharsets.UTF_8).length >= 256) {
            return false;
        }
        String[] parts = words(text);
        if (parts.length < 3 || parts.length % 2 != 1 || !parts[0].equals("SET")) {
            return false;
        }
        Set<String> seen = new HashSet<>();
        for (int i = 1; i < parts.length; i += 2) {
            String name = parts[i];
            String value = parts[i + 1];
            if (!seen.add(name) || !value.matches("[!-~]+")) {
                return false;
            }
            boolean accepted = switch (name) {
                case "OWNER" -> value.matches("\\+[1-9][0-9]{6,14}");
                case "PHONE2", "PHONE3", "PHONE4", "PHONE5" -> value.equals("-") || value.matches("\\+[1-9][0-9]{6,14}");
                case "PIN" -> value.matches("[0-9]{6,8}");
                case "BT", "ROAMING" -> value.equals("ON") || value.equals("OFF");
                case "APN" -> value.length() <= 63 && !value.contains("\"") && !value.contains("\\");
                case "APN_USER", "APN_PASS" -> value.length() <= 31;
                case "SERVER" -> validServer(value);
                default -> false;
            };
            if (!accepted) {
                return false;
            }
        }
        return true;
    }

    private static boolean validServer(String value) {
        try {
            URI uri = URI.create(value);
            return value.length() <= 127 && "https".equals(uri.getScheme()) && Objects.nonNull(uri.getHost())
                    && !uri.getHost().isEmpty() && Objects.isNull(uri.getRawUserInfo())
                    && Objects.isNull(uri.getRawQuery()) && Objects.isNull(uri.getRawFragment());
        } catch (IllegalArgumentException exception) {
            return false;
        }
    }

    static String redact(String text) {
        String[] parts = words(text);
        if (parts.length > 0 && parts[0].equals("SET")) {
            for (int i = 1; i + 1 < parts.length; i += 2) {
                if (parts[i].equals("PIN") || parts[i].equals("APN_PASS")) {
                    parts[i + 1] = "<hidden>";
                }
            }
        }
        return String.join(" ", parts);
    }

    private static Document publicCommand(Document command) {
        Document result = new Document(command);
        result.put("text", redact(result.getString("text")));
        return result;
    }

    private static List<Document> commands(Document device) {
        if (Objects.isNull(device)) {
            return List.of();
        }
        List<Document> items = device.getList("commands", Document.class);
        return Objects.isNull(items) ? List.of() : items;
    }

    @PostMapping("/v1/devices/{device}/commands")
    public ResponseEntity<Object> enqueue(HttpServletRequest request, @PathVariable String device) {
        String user = auth.user(request);
        Map<String, Object> input = Api.body(request, 1024, "text");
        String text = normalize(Api.text(input, "text"));
        if (!valid(text)) {
            throw Api.error(400, "unsupported_command");
        }
        store.collection("devices").updateOne(new Document("_id", device).append("owner_id", user)
                        .append("commands.31", new Document("$exists", true)),
                new Document("$pull", new Document("commands", new Document("state", new Document("$ne", "queued")))));
        Document command = new Document("id", new ObjectId().toHexString()).append("text", text)
                .append("state", "queued").append("created_at", new Date());
        Document filter = new Document("_id", device).append("owner_id", user)
                .append("deleting", new Document("$ne", true)).append("commands.31", new Document("$exists", false));
        if (text.equals("GET SETTINGS")) {
            filter.append("commands", new Document("$not", new Document("$elemMatch",
                    new Document("text", "GET SETTINGS").append("state", "queued"))));
        }
        if (store.collection("devices").updateOne(filter, new Document("$push", new Document("commands", command))).getMatchedCount() == 0) {
            if (text.equals("GET SETTINGS")) {
                Document existing = store.collection("devices").find(new Document("_id", device).append("owner_id", user)
                        .append("deleting", new Document("$ne", true))).first();
                for (Document item : commands(existing)) {
                    if ("GET SETTINGS".equals(item.getString("text")) && "queued".equals(item.getString("state"))) {
                        return Api.response(201, publicCommand(item));
                    }
                }
            }
            throw Api.error(409, "device_unavailable_or_command_history_full");
        }
        return Api.response(201, publicCommand(command));
    }

    @GetMapping("/v1/devices/{device}/commands")
    public ResponseEntity<Object> list(HttpServletRequest request, @PathVariable String device) {
        String user = auth.user(request);
        Document found = store.collection("devices").find(new Document("_id", device).append("owner_id", user)).first();
        if (Objects.isNull(found)) {
            throw Api.error(404, "device_not_found");
        }
        return Api.response(200, new Document("commands", commands(found).stream().map(CommandController::publicCommand).toList())
                .append("settings", found.get("settings")));
    }

    @GetMapping("/v1/device/commands/next")
    public ResponseEntity<Object> poll(HttpServletRequest request) {
        Document device = auth.device(request);
        Document identity = new Document("_id", device.get("_id")).append("token_hash", device.get("token_hash"))
                .append("deleting", new Document("$ne", true));
        Document found = store.collection("devices").find(identity).first();
        if (Objects.isNull(found)) {
            throw Api.error(401, "device_authentication_required");
        }
        for (Document command : commands(found)) {
            if (!"queued".equals(command.getString("state"))) {
                continue;
            }
            if (!valid(command.getString("text"))) {
                Document filter = new Document(identity).append("commands", new Document("$elemMatch",
                        new Document("id", command.get("id")).append("state", "queued")));
                Document update = new Document("commands.$.state", "failed").append("commands.$.result", "ERR UNSUPPORTED_COMMAND")
                        .append("commands.$.text", redact(command.getString("text"))).append("commands.$.finished_at", new Date());
                store.collection("devices").updateOne(filter, new Document("$set", update));
                continue;
            }
            return Api.response(200, command);
        }
        return Api.response(204, null);
    }

    @PostMapping("/v1/device/commands/{command}/result")
    public ResponseEntity<Object> acknowledge(HttpServletRequest request, @PathVariable String command) {
        Document device = auth.device(request);
        String result = Api.text(Api.body(request, 2048, "result"), "result");
        if (result.isEmpty() || result.getBytes(StandardCharsets.UTF_8).length > 1024) {
            throw Api.error(400, "invalid_result");
        }
        String state = result.startsWith("OK") ? "completed" : "failed";
        Document identity = new Document("_id", device.get("_id")).append("token_hash", device.get("token_hash"))
                .append("deleting", new Document("$ne", true));
        Document filter = new Document(identity).append("commands", new Document("$elemMatch",
                new Document("id", command).append("state", "queued")));
        Date received = new Date();
        try (ClientSession session = store.client.startSession()) {
            session.withTransaction(() -> {
                Document pending = store.collection("devices").find(session, filter).first();
                if (Objects.isNull(pending)) {
                    Document duplicate = store.collection("devices").find(session, new Document(identity).append("commands",
                            new Document("$elemMatch", new Document("id", command).append("result", result)))).first();
                    if (Objects.isNull(duplicate)) {
                        throw Api.error(409, "command_not_pending");
                    }
                    return true;
                }
                Document update = new Document("commands.$.state", state).append("commands.$.result", result)
                        .append("commands.$.finished_at", received);
                for (Document item : commands(pending)) {
                    if (command.equals(item.getString("id"))) {
                        update.append("commands.$.text", redact(item.getString("text")));
                    }
                }
                if (state.equals("completed") && result.startsWith("OK settings=1 ")) {
                    Document settings = new Document("result", result).append("revision", SettingsSnapshots.revision(result))
                            .append("received_at", received).append("command_id", command);
                    if (SettingsSnapshots.newerOrEqual(settings, pending.get("settings", Document.class))) {
                        update.append("settings", settings);
                    }
                }
                store.collection("devices").updateOne(session, filter, new Document("$set", update));
                return true;
            });
        }
        return Api.response(204, null);
    }
}
