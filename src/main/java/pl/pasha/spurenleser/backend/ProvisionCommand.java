package pl.pasha.spurenleser.backend;

import java.util.Date;
import java.util.Map;
import org.bson.Document;

public final class ProvisionCommand {
    private ProvisionCommand() {
    }

    public static void run(String[] args) {
        ch.qos.logback.classic.Logger mongoLog = (ch.qos.logback.classic.Logger)
                org.slf4j.LoggerFactory.getLogger("org.mongodb.driver");
        mongoLog.setLevel(ch.qos.logback.classic.Level.WARN);
        if (args.length != 3 || !args[1].equals("--device") || !args[2].matches("[0-9a-f]{12}")) {
            throw new IllegalArgumentException("Usage: provision --device <12 lowercase hexadecimal characters>");
        }
        String id = args[2];
        String token = Api.secret("dev_");
        String claim = Api.secret("claim_");
        try (Store store = new Store(System.getenv().getOrDefault("MONGO_URI", "mongodb://127.0.0.1:27128"),
                System.getenv().getOrDefault("MONGO_DATABASE", "tracker"))) {
            store.collection("devices").insertOne(new Document("_id", id).append("owner_id", "").append("name", "")
                    .append("token_hash", Api.digest(token)).append("claim_hash", Api.digest(claim)).append("created_at", new Date()));
            System.out.println(Api.json(Map.of("device_id", id, "device_token", token, "claim_code", claim)));
        } catch (RuntimeException exception) {
            throw new IllegalStateException("Provisioning failed: check device ID, duplicate ID and database availability");
        }
    }
}
