package pl.pasha.spurenleser.backend;

import com.mongodb.client.MongoCollection;
import com.mongodb.client.result.UpdateResult;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.bson.Document;
import org.bson.conversions.Bson;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class FirmwareControllerTest {
    @TempDir
    Path directory;
    private AuthService auth;
    private Store store;
    private MongoCollection<Document> devices;
    private FirmwareController controller;
    private FirmwareCatalog catalog;
    private Document device;
    private Map<String, Object> metadata;
    private Map<String, Object> release;
    private byte[] image;
    private String hash;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setup() throws Exception {
        store = mock(Store.class);
        auth = mock(AuthService.class);
        devices = mock(MongoCollection.class);
        when(store.collection("devices")).thenReturn(devices);
        device = new Document("_id", "abcdef123456").append("token_hash", "hash").append("owner_id", "user_owner");
        when(auth.device(any())).thenReturn(device);
        when(devices.updateOne(any(Bson.class), any(Bson.class))).thenAnswer(invocation -> {
            Document update = invocation.getArgument(1);
            device.put("firmware", update.get("$set", Document.class).get("firmware"));
            Document filter = invocation.getArgument(0);
            assertEquals("hash", filter.get("token_hash"));
            assertEquals("user_owner", filter.get("owner_id"));
            assertEquals(new Document("$ne", true), filter.get("deleting"));
            List<?> binding = filter.getList("$or", Document.class);
            assertEquals(new Document("firmware", new Document("$exists", false)), binding.getFirst());
            assertEquals(metadata.get("board_id"), ((Document) binding.get(1)).get("firmware.board_id"));
            return UpdateResult.acknowledged(1, 1L, null);
        });
        metadata = new HashMap<>(Map.of("board_id", "tracker-v1", "chip", "esp32", "layout_id", "ota-v1",
                "project_name", "tracker", "version", "1.0", "release", 1, "external_power", false, "battery_percent", 71));
        image = "firmware-test-image".getBytes(StandardCharsets.UTF_8);
        hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        release = new HashMap<>(Map.of("board_id", "tracker-v1", "chip", "esp32", "layout_id", "ota-v1",
                "project_name", "tracker", "version", "2.0", "release", 2, "sha256", hash, "size", image.length,
                "file", hash + ".bin"));
        Files.write(directory.resolve(hash + ".bin"), image);
        writeCatalog(List.of(release));
        catalog = new FirmwareCatalog(directory.toString());
        controller = new FirmwareController(store, auth, catalog);
    }

    @AfterEach
    void closeStore() {
        store.close();
    }

    @Test
    void requiresAuthenticationBeforeReadingMetadataOrCatalog() {
        doThrow(Api.error(401, "device_authentication_required")).when(auth).device(any());
        assertEquals(401, assertThrows(ApiException.class, () -> controller.check(request())).status());
        assertEquals(401, assertThrows(ApiException.class, () -> controller.image(request(), hash)).status());
        verifyNoInteractions(devices);
    }

    @Test
    void powerBoundaryAndExternalSupplyAreEnforced() {
        metadata.put("battery_percent", 70);
        assertEquals(204, controller.check(request()).getStatusCode().value());
        metadata.put("battery_percent", 71);
        ResponseEntity<Object> offered = controller.check(request());
        assertEquals(200, offered.getStatusCode().value());
        assertEquals("/v1/device/firmware/" + hash + "/image", ((Map<?, ?>) offered.getBody()).get("download_path"));
        metadata.put("battery_percent", -1);
        metadata.put("external_power", true);
        assertEquals(200, controller.check(request()).getStatusCode().value());
        assertTrue(device.get("firmware", Document.class).containsKey("reported_at"));
    }

    @Test
    void unknownBoardChipLayoutAndProjectNeverFallBack() {
        for (String field : List.of("board_id", "chip", "layout_id", "project_name")) {
            Object original = metadata.put(field, "foreign");
            assertEquals(204, controller.check(request()).getStatusCode().value());
            assertEquals(404, assertThrows(ApiException.class, () -> controller.image(request(), hash)).status());
            metadata.put(field, original);
            device.remove("firmware");
        }
    }

    @Test
    void boundHardwareIdentityCannotBeChanged() {
        controller.check(request());
        for (String field : List.of("board_id", "chip", "layout_id", "project_name")) {
            Object original = metadata.put(field, "foreign");
            ApiException error = assertThrows(ApiException.class, () -> controller.check(request()));
            assertEquals(409, error.status());
            assertEquals("firmware_identity_mismatch", error.code());
            metadata.put(field, original);
        }
    }

    @Test
    void equalOlderAndFailedReleasesAreNotOffered() {
        metadata.put("release", 2);
        assertEquals(204, controller.check(request()).getStatusCode().value());
        metadata.put("release", 3);
        assertEquals(204, controller.check(request()).getStatusCode().value());
        metadata.put("release", 1);
        metadata.put("failed_release", 2);
        assertEquals(204, controller.check(request()).getStatusCode().value());
        assertEquals(404, assertThrows(ApiException.class, () -> controller.image(request(), hash)).status());
    }

    @Test
    void downloadsOnlyValidatedImageForReportedIdentity() throws Exception {
        assertEquals(404, assertThrows(ApiException.class, () -> controller.image(request(), hash)).status());
        controller.check(request());
        ResponseEntity<byte[]> result = controller.image(request(), hash);
        assertArrayEquals(image, result.getBody());
        assertEquals(image.length, result.getHeaders().getContentLength());
        assertEquals("application/octet-stream", result.getHeaders().getContentType().toString());
        assertEquals(404, assertThrows(ApiException.class, () -> controller.image(request(), "../catalog.json")).status());
        byte[] tampered = image.clone();
        tampered[0] ^= 1;
        Files.write(directory.resolve(hash + ".bin"), tampered);
        assertEquals(503, assertThrows(ApiException.class, () -> controller.image(request(), hash)).status());
        assertEquals(503, assertThrows(ApiException.class, () -> controller.check(request())).status());
    }

    @Test
    void incorrectMetadataAndConcurrentDeviceRemovalFailClosed() {
        for (Object invalid : List.of(101, -2, 70.5, "71")) {
            metadata.put("battery_percent", invalid);
            assertEquals(400, assertThrows(ApiException.class, () -> controller.check(request())).status());
        }
        metadata.put("battery_percent", 71);
        when(devices.updateOne(any(Bson.class), any(Bson.class))).thenReturn(UpdateResult.acknowledged(0, 0L, null));
        assertEquals(401, assertThrows(ApiException.class, () -> controller.check(request())).status());
    }

    @Test
    void disabledCatalogReturnsNoReleaseAndCatalogRejectsDuplicatesTraversalAndSymlinks() throws Exception {
        assertTrue(new FirmwareCatalog("").releases().isEmpty());
        Files.delete(directory.resolve("catalog.json"));
        assertTrue(catalog.releases().isEmpty());
        writeCatalog(List.of(release, release));
        assertEquals(503, assertThrows(ApiException.class, catalog::releases).status());
        release.put("file", "../image.bin");
        writeCatalog(List.of(release));
        assertEquals(503, assertThrows(ApiException.class, catalog::releases).status());
        release.put("file", hash + ".bin");
        writeCatalog(List.of(release));
        Files.delete(directory.resolve(hash + ".bin"));
        Files.createSymbolicLink(directory.resolve(hash + ".bin"), directory.resolve("catalog.json"));
        assertEquals(503, assertThrows(ApiException.class, () -> catalog.image(catalog.releases().getFirst())).status());
    }

    @Test
    void highestCompatibleReleaseWins() throws Exception {
        Map<String, Object> higher = new HashMap<>(release);
        byte[] newerImage = "newer-firmware".getBytes(StandardCharsets.UTF_8);
        String newerHash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(newerImage));
        higher.put("release", 3);
        higher.put("sha256", newerHash);
        higher.put("file", newerHash + ".bin");
        higher.put("size", newerImage.length);
        Files.write(directory.resolve(newerHash + ".bin"), newerImage);
        writeCatalog(new ArrayList<>(List.of(higher, release)));
        assertEquals(3L, ((Map<?, ?>) controller.check(request()).getBody()).get("release"));
        assertFalse(FirmwareController.powerAllows(Map.of("external_power", false, "battery_percent", 101)));
    }

    @Test
    void signedReleaseExposesSignatureAndChecksItBeforeServing() throws Exception {
        KeyPair keys = signedRelease();
        Map<?, ?> manifest = (Map<?, ?>) controller.check(request()).getBody();
        assertEquals(FirmwareSignatures.ALGORITHM, manifest.get("signature_algorithm"));
        assertEquals(FirmwareSignatures.KEY_ID, manifest.get("key_id"));
        assertEquals(release.get("signature"), manifest.get("signature"));
        assertArrayEquals(image, controller.image(request(), hash).getBody());
        String signature = (String) release.get("signature");
        release.put("signature", (signature.startsWith("0") ? "1" : "0") + signature.substring(1));
        writeCatalog(List.of(release));
        assertEquals(503, assertThrows(ApiException.class, () -> controller.check(request())).status());
        release.put("signature", signature);
        writeCatalog(List.of(release));
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        FirmwareCatalog wrongKey = new FirmwareCatalog(directory.toString(), generator.generateKeyPair().getPublic());
        assertEquals(503, assertThrows(ApiException.class, () -> wrongKey.image(wrongKey.releases().getFirst())).status());
        assertTrue(FirmwareSignatures.verify(image, signature, keys.getPublic()));
    }

    @Test
    void signedImageCannotBeReplacedEvenWhenCatalogHashIsChanged() throws Exception {
        signedRelease();
        byte[] replacement = "replacement-image".getBytes(StandardCharsets.UTF_8);
        String digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(replacement));
        release.put("sha256", digest);
        release.put("file", digest + ".bin");
        release.put("size", replacement.length);
        Files.write(directory.resolve(digest + ".bin"), replacement);
        writeCatalog(List.of(release));
        assertEquals(503, assertThrows(ApiException.class, () -> controller.check(request())).status());
    }

    @Test
    void unknownKeysMalformedAndMissingSignaturesFailClosed() throws Exception {
        signedRelease();
        release.put("key_id", "unknown-key");
        writeCatalog(List.of(release));
        assertEquals(503, assertThrows(ApiException.class, catalog::releases).status());
        release.put("key_id", FirmwareSignatures.KEY_ID);
        release.remove("signature");
        writeCatalog(List.of(release));
        assertEquals(503, assertThrows(ApiException.class, catalog::releases).status());
        release.remove("key_id");
        release.remove("signature_algorithm");
        release.put("release", 901);
        writeCatalog(List.of(release));
        assertEquals(503, assertThrows(ApiException.class, catalog::releases).status());
    }

    private KeyPair signedRelease() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair keys = generator.generateKeyPair();
        Signature signer = Signature.getInstance("SHA256withECDSAinP1363Format");
        signer.initSign(keys.getPrivate());
        signer.update(image);
        release.put("signature_algorithm", FirmwareSignatures.ALGORITHM);
        release.put("key_id", FirmwareSignatures.KEY_ID);
        release.put("signature", HexFormat.of().formatHex(signer.sign()));
        writeCatalog(List.of(release));
        catalog = new FirmwareCatalog(directory.toString(), keys.getPublic());
        controller = new FirmwareController(store, auth, catalog);
        return keys;
    }

    private void writeCatalog(List<Map<String, Object>> rows) throws Exception {
        Files.writeString(directory.resolve("catalog.json"), Api.json(rows));
    }

    private MockHttpServletRequest request() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setContentType("application/json");
        request.setContent(Api.json(metadata).getBytes(StandardCharsets.UTF_8));
        return request;
    }
}
