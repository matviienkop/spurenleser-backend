package pl.pasha.spurenleser.backend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.mongodb.client.ClientSession;
import com.mongodb.client.FindIterable;
import com.mongodb.client.MongoCollection;
import com.mongodb.client.result.UpdateResult;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import org.bson.Document;
import org.bson.conversions.Bson;
import org.junit.jupiter.api.Test;

class SettingsSnapshotsTest {
    private static final String RESULT = "OK settings=1 rev=17 record=30 send=120 bt=1 roaming=1 owner_set=1 pin_set=1 apn=internet user=- pass_set=1 server=https://spurenleser.example owner=+48123456789 p2=- p3=- p4=- p5=-";

    private static List<Document> parts(String result, long revision) throws Exception {
        byte[] bytes = result.getBytes(StandardCharsets.UTF_8);
        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        List<Document> events = new ArrayList<>();
        int total = (bytes.length + 47) / 48;
        for (int i = 0; i < total; i++) {
            String chunk = HexFormat.of().formatHex(bytes, i * 48, Math.min(bytes.length, (i + 1) * 48));
            events.add(new Document("type", "settings_part").append("received_at", new Date(1000 + i))
                    .append("data", new Document("snapshot", hash).append("revision", revision).append("part", i)
                            .append("total", total).append("chunk", chunk)));
        }
        return events;
    }

    @Test
    void joinsOutOfOrderDuplicatesOnlyWhenComplete() throws Exception {
        List<Document> events = parts(RESULT, 17);
        assertNull(SettingsSnapshots.assemble(events.subList(0, events.size() - 1)));
        events.add(events.getFirst());
        Collections.reverse(events);
        Document settings = SettingsSnapshots.assemble(events);
        assertNotNull(settings);
        assertEquals(RESULT, settings.getString("result"));
        assertEquals(17L, settings.getLong("revision"));
        assertEquals(new Date(1003), settings.getDate("received_at"));
    }

    @Test
    void rejectsHashRevisionAndConflictingChunks() throws Exception {
        assertNull(SettingsSnapshots.assemble(parts(RESULT, 18)));
        List<Document> corrupt = parts(RESULT, 17);
        corrupt.getFirst().get("data", Document.class).put("chunk", "00".repeat(48));
        assertNull(SettingsSnapshots.assemble(corrupt));
        List<Document> conflicting = parts(RESULT, 17);
        Document duplicate = Document.parse(conflicting.getFirst().toJson());
        duplicate.get("data", Document.class).put("chunk", "00".repeat(48));
        conflicting.add(duplicate);
        assertNull(SettingsSnapshots.assemble(conflicting));
        assertNull(SettingsSnapshots.assemble(parts("OK settings=1 rev=17 rev=17", 17)));
    }

    @Test
    void validatesPartsAndRejectsOversizeSnapshots() throws Exception {
        Document data = parts(RESULT, 17).getFirst().get("data", Document.class);
        data.put("part", 0.5);
        assertThrows(IllegalArgumentException.class, () -> SettingsSnapshots.validate(data));
        data.put("part", 0);
        data.put("revision", 4294967296L);
        assertThrows(IllegalArgumentException.class, () -> SettingsSnapshots.validate(data));
        assertNull(SettingsSnapshots.assemble(parts("OK settings=1 rev=17 value=" + "a".repeat(1000), 17)));
    }

    @Test
    void oldCommandCannotReplaceNewConfirmedRevision() {
        Document current = new Document("result", RESULT);
        assertFalse(SettingsSnapshots.newerOrEqual(new Document("result", "OK settings=1 rev=16"), current));
        assertFalse(SettingsSnapshots.newerOrEqual(new Document("result", "OK settings=1 old=1"), current));
        assertTrue(SettingsSnapshots.newerOrEqual(new Document("result", "OK settings=1 rev=17"), current));
        assertTrue(SettingsSnapshots.newerOrEqual(new Document("result", "OK settings=1 rev=18"), current));
        assertEquals(-1, SettingsSnapshots.revision("OK settings=1 rev=4294967296"));
        current.put("received_at", new Date(200));
        assertFalse(SettingsSnapshots.newerOrEqual(new Document("result", RESULT).append("received_at", new Date(100)), current));
    }

    @Test
    @SuppressWarnings("unchecked")
    void ingestReadsPreviousBatchPartsInsideSameTransaction() throws Exception {
        try (Store store = mock(Store.class); ClientSession session = mock(ClientSession.class)) {
            MongoCollection<Document> events = mock(MongoCollection.class);
            MongoCollection<Document> devices = mock(MongoCollection.class);
            FindIterable<Document> foundParts = mock(FindIterable.class);
            FindIterable<Document> foundDevice = mock(FindIterable.class);
            when(store.collection("events")).thenReturn(events);
            when(store.collection("devices")).thenReturn(devices);
            when(events.find(eq(session), any(Bson.class))).thenReturn(foundParts);
            when(foundParts.limit(1025)).thenReturn(foundParts);
            List<Document> all = parts(RESULT, 17);
            org.mockito.Mockito.doReturn(new ArrayList<>(all)).when(foundParts).into(any(ArrayList.class));
            when(devices.find(eq(session), any(Bson.class))).thenReturn(foundDevice);
            when(foundDevice.first()).thenReturn(new Document("_id", "device"));
            when(devices.updateOne(eq(session), any(Bson.class), any(Bson.class))).thenAnswer(invocation -> {
                Document update = invocation.getArgument(2);
                assertEquals(RESULT, update.get("$set", Document.class).get("settings", Document.class).getString("result"));
                return UpdateResult.acknowledged(1, 1L, null);
            });
            SettingsSnapshots.ingest(store, session, new Document("_id", "device"), List.of(all.getLast()));
            org.mockito.Mockito.verify(devices).updateOne(eq(session), any(Bson.class), any(Bson.class));
        }
    }
}
