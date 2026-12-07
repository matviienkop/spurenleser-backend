package pl.pasha.spurenleser.backend;

import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Map;
import org.bson.Document;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public final class DiagnosticsController {
    private static final List<String> TYPES = List.of("power_change", "upload_status", "modem_recovery", "diagnostics", "boot");
    private final Store store;
    private final AuthService auth;

    public DiagnosticsController(Store store, AuthService auth) {
        this.store = store;
        this.auth = auth;
    }

    @GetMapping("/v1/devices/{device}/diagnostics")
    public ResponseEntity<Object> diagnostics(HttpServletRequest request, @PathVariable String device) {
        auth.owned(request, device);
        int limit = 100;
        String requestedLimit = request.getParameter("limit");
        if (Objects.nonNull(requestedLimit) && !requestedLimit.isEmpty()) {
            try {
                limit = Integer.parseInt(requestedLimit);
                if (limit < 1 || limit > 100) {
                    throw new IllegalArgumentException();
                }
            } catch (IllegalArgumentException exception) {
                throw Api.error(400, "invalid_limit");
            }
        }
        List<Document> events = store.collection("events").find(new Document("device", device)
                        .append("type", new Document("$in", new ArrayList<>(TYPES))))
                .sort(new Document("received_at", -1).append("_id", -1)).limit(limit)
                .into(new ArrayList<>());
        return Api.response(200, Map.of("events", events.stream().map(TelemetryController::publicEvent).toList()));
    }
}
