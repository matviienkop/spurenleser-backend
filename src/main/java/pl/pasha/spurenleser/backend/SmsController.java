package pl.pasha.spurenleser.backend;

import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.bson.Document;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public final class SmsController {
    private final Store store;
    private final AuthService auth;

    public SmsController(Store store, AuthService auth) {
        this.store = store;
        this.auth = auth;
    }

    @GetMapping("/v1/devices/{device}/sms")
    public ResponseEntity<Object> list(HttpServletRequest request, @PathVariable String device,
                                      @RequestParam(defaultValue = "") String before, @RequestParam(defaultValue = "") String id) {
        auth.owned(request, device);
        List<Document> pipeline = new ArrayList<>();
        pipeline.add(new Document("$match", new Document("device", device).append("type", "sms_part")));
        pipeline.add(new Document("$group", new Document("_id", "$data.message_id").append("received_at", new Document("$min", "$received_at"))));
        if (!before.isEmpty()) {
            Date date;
            try {
                date = Date.from(Instant.parse(before));
                if (id.length() != 64) {
                    throw new IllegalArgumentException("invalid id");
                }
            } catch (RuntimeException exception) {
                throw Api.error(400, "invalid_cursor");
            }
            pipeline.add(new Document("$match", new Document("$or", List.of(new Document("received_at", new Document("$lt", date)),
                    new Document("received_at", date).append("_id", new Document("$lt", id))))));
        }
        pipeline.add(new Document("$sort", new Document("received_at", -1).append("_id", -1)));
        pipeline.add(new Document("$limit", 21));
        List<Document> groups = store.collection("events").aggregate(pipeline).into(new ArrayList<>());
        boolean more = groups.size() > 20;
        if (more) {
            groups = groups.subList(0, 20);
        }
        List<Document> messages = new ArrayList<>();
        for (Document group : groups) {
            String messageId = group.getString("_id");
            List<Document> parts = store.collection("events").aggregate(List.of(
                    new Document("$match", new Document("device", device).append("type", "sms_part").append("data.message_id", messageId)),
                    new Document("$group", new Document("_id", "$data.part").append("event", new Document("$first", "$$ROOT"))),
                    new Document("$replaceRoot", new Document("newRoot", "$event")), new Document("$limit", 5))).into(new ArrayList<>());
            messages.add(SmsDecoder.decode(messageId, parts).append("received_at", group.getDate("received_at")));
        }
        String nextBefore = "";
        String nextId = "";
        if (more) {
            Document last = groups.getLast();
            nextBefore = last.getDate("received_at").toInstant().toString();
            nextId = last.getString("_id");
        }
        return Api.response(200, Map.of("messages", messages, "next_before", nextBefore, "next_id", nextId));
    }
}
