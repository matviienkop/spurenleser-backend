package pl.pasha.spurenleser.backend;

import com.mongodb.ConnectionString;
import com.mongodb.MongoClientSettings;
import com.mongodb.ReadConcern;
import com.mongodb.WriteConcern;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoClients;
import com.mongodb.client.MongoCollection;
import com.mongodb.client.MongoDatabase;
import com.mongodb.client.model.IndexOptions;
import jakarta.annotation.PreDestroy;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.bson.Document;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class Store implements AutoCloseable {
    public final MongoClient client;
    public final MongoDatabase db;

    public Store(@Value("${MONGO_URI:mongodb://127.0.0.1:27128}") String uri,
            @Value("${MONGO_DATABASE:tracker}") String database) {
        client = MongoClients.create(MongoClientSettings.builder().applyConnectionString(new ConnectionString(uri))
                .applyToClusterSettings(settings -> settings.serverSelectionTimeout(5, TimeUnit.SECONDS))
                .applyToSocketSettings(settings -> settings.connectTimeout(5, TimeUnit.SECONDS).readTimeout(15, TimeUnit.SECONDS))
                .readConcern(ReadConcern.MAJORITY).writeConcern(WriteConcern.MAJORITY.withJournal(true))
                .build());
        db = client.getDatabase(database);
        try {
            db.runCommand(new Document("ping", 1));
            indexes();
        } catch (RuntimeException exception) {
            client.close();
            throw new IllegalStateException("Cannot connect to MongoDB or create required indexes");
        }
    }

    public MongoCollection<Document> collection(String name) {
        return db.getCollection(name);
    }

    private void indexes() {
        collection("users").createIndex(new Document("email", 1), new IndexOptions().unique(true));
        collection("users").createIndex(new Document("google_sub", 1), new IndexOptions().unique(true)
                .partialFilterExpression(new Document("google_sub", new Document("$type", "string"))));
        collection("devices").createIndex(new Document("token_hash", 1), new IndexOptions().unique(true));
        collection("devices").createIndex(new Document("owner_id", 1).append("_id", 1));
        for (String name : List.of("sessions", "auth_limits", "device_challenges", "google_challenges")) {
            collection(name).createIndex(new Document("expires_at", 1), new IndexOptions().expireAfter(0L, TimeUnit.SECONDS));
        }
        collection("events").createIndex(new Document("device", 1).append("type", 1).append("data.message_id", 1));
        collection("events").createIndex(new Document("device", 1).append("type", 1).append("data.snapshot", 1));
        collection("events").createIndex(new Document("device", 1).append("type", 1).append("recorded_at", 1).append("boot", 1).append("seq", 1));
    }

    @Override
    @PreDestroy
    public void close() {
        client.close();
    }
}
