package pl.pasha.spurenleser.backend;

import java.util.Map;
import org.bson.Document;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HealthController {
    private final Store store;

    public HealthController(Store store) {
        this.store = store;
    }

    @GetMapping("/healthz")
    public ResponseEntity<Object> health() {
        return Api.response(200, Map.of("status", "ok"));
    }

    @GetMapping("/readyz")
    public ResponseEntity<Object> ready() {
        try {
            store.db.runCommand(new Document("ping", 1));
        } catch (RuntimeException exception) {
            throw Api.error(503, "database_unavailable");
        }
        return Api.response(200, Map.of("status", "ready"));
    }
}
