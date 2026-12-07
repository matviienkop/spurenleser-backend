package pl.pasha.spurenleser.backend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.mongodb.client.FindIterable;
import com.mongodb.client.MongoCollection;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.Map;
import org.bson.Document;
import org.junit.jupiter.api.Test;

class DiagnosticsControllerTest {
    @Test
    void diagnosticsRequiresOwnershipAndReturnsDiagnosticMetadata() {
        try (Store store = mock(Store.class)) {
            AuthService auth = mock(AuthService.class);
            MongoCollection<Document> events = mock(MongoCollection.class);
            FindIterable<Document> found = mock(FindIterable.class);
            HttpServletRequest request = mock(HttpServletRequest.class);
            Document stored = new Document("_id", "tracker:boot:4").append("hash", "secret")
                    .append("device", "tracker").append("type", "power_change")
                    .append("source", "device").append("received_at", "time")
                    .append("data", new Document("from", "battery").append("to", "usb"));
            when(store.collection("events")).thenReturn(events);
            when(events.find(any(Document.class))).thenReturn(found);
            when(found.sort(any(Document.class))).thenReturn(found);
            when(found.limit(100)).thenReturn(found);
            when(found.into(any())).thenReturn(List.of(stored));

            Object body = new DiagnosticsController(store, auth).diagnostics(request, "tracker").getBody();

            verify(auth).owned(request, "tracker");
            verify(events).find(new Document("device", "tracker").append("type", new Document("$in",
                    List.of("power_change", "upload_status", "modem_recovery", "diagnostics", "boot"))));
            verify(found).sort(new Document("received_at", -1).append("_id", -1));
            Map<?, ?> response = (Map<?, ?>) body;
            Map<?, ?> event = (Map<?, ?>) ((List<?>) response.get("events")).getFirst();
            assertEquals("power_change", event.get("type"));
            assertEquals("device", event.get("source"));
            assertEquals("usb", ((Map<?, ?>) event.get("data")).get("to"));
            assertFalse(event.containsKey("hash") || event.containsKey("_id"));
        }
    }

    @Test
    void diagnosticsLimitMustStayWithinOneAndOneHundred() {
        try (Store store = mock(Store.class)) {
            DiagnosticsController controller = new DiagnosticsController(store, mock(AuthService.class));
            HttpServletRequest request = mock(HttpServletRequest.class);
            when(request.getParameter("limit")).thenReturn("101");

            ApiException exception = assertThrows(ApiException.class, () -> controller.diagnostics(request, "tracker"));

            assertEquals("invalid_limit", exception.code());
        }
    }
}
