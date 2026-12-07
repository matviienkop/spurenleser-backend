package pl.pasha.spurenleser.backend;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Comparator;
import java.util.Date;
import java.util.Map;
import java.util.List;
import java.util.Objects;
import org.bson.Document;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class FirmwareController {
    private final Store store;
    private final AuthService auth;
    private final FirmwareCatalog catalog;

    public FirmwareController(Store store, AuthService auth, FirmwareCatalog catalog) {
        this.store = store;
        this.auth = auth;
        this.catalog = catalog;
    }

    @PostMapping("/v1/device/firmware/check")
    public ResponseEntity<Object> check(HttpServletRequest request) {
        Document device = auth.device(request);
        Map<String, Object> body = Api.body(request, 4096, "board_id", "chip", "layout_id", "project_name", "version",
                "release", "external_power", "battery_percent", "failed_release");
        Document reported = validate(body);
        Document existing = device.get("firmware", Document.class);
        Document identity = new Document();
        for (String field : List.of("board_id", "chip", "layout_id", "project_name")) {
            if (Objects.nonNull(existing) && !Objects.equals(existing.get(field), reported.get(field))) {
                throw Api.error(409, "firmware_identity_mismatch");
            }
            identity.append("firmware." + field, reported.get(field));
        }
        reported.append("reported_at", new Date());
        long matched = store.collection("devices").updateOne(new Document("_id", device.get("_id"))
                        .append("token_hash", device.get("token_hash")).append("owner_id", device.get("owner_id"))
                        .append("deleting", new Document("$ne", true))
                        .append("$or", List.of(new Document("firmware", new Document("$exists", false)), identity)),
                new Document("$set", new Document("firmware", reported))).getMatchedCount();
        if (matched != 1) {
            throw Api.error(401, "device_authentication_required");
        }
        if (!powerAllows(reported)) {
            return Api.response(204, null);
        }
        FirmwareCatalog.Release release = catalog.releases().stream().filter(item -> eligible(item, reported))
                .max(Comparator.comparingLong(FirmwareCatalog.Release::release)).orElse(null);
        if (Objects.isNull(release)) {
            return Api.response(204, null);
        }
        catalog.image(release);
        return Api.response(200, release.manifest());
    }

    @GetMapping("/v1/device/firmware/{sha}/image")
    public ResponseEntity<byte[]> image(HttpServletRequest request, @PathVariable String sha) {
        Document device = auth.device(request);
        Document reported = device.get("firmware", Document.class);
        if (!sha.matches("[a-f0-9]{64}") || Objects.isNull(reported) || !powerAllows(reported)) {
            throw Api.error(404, "firmware_not_found");
        }
        FirmwareCatalog.Release release = catalog.releases().stream()
                .filter(item -> item.sha256().equals(sha) && eligible(item, reported)).findFirst().orElse(null);
        if (Objects.isNull(release)) {
            throw Api.error(404, "firmware_not_found");
        }
        byte[] image = catalog.image(release);
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_OCTET_STREAM).contentLength(image.length)
                .header("Cache-Control", "private, max-age=31536000, immutable").body(image);
    }

    static Document validate(Map<String, Object> body) {
        try {
            Document result = new Document();
            for (String key : new String[] {"board_id", "chip", "layout_id", "project_name", "version"}) {
                result.append(key, FirmwareCatalog.identifier(body.get(key)));
            }
            long release = FirmwareCatalog.integer(body.get("release"));
            long battery = FirmwareCatalog.integer(body.get("battery_percent"));
            Object external = body.get("external_power");
            long failed = body.containsKey("failed_release") ? FirmwareCatalog.integer(body.get("failed_release")) : 0;
            if (release < 0 || failed < 0 || battery < -1 || battery > 100 || !(external instanceof Boolean)) {
                throw new IllegalArgumentException("Invalid firmware metadata");
            }
            return result.append("release", release).append("battery_percent", battery).append("external_power", external)
                    .append("failed_release", failed);
        } catch (IllegalArgumentException exception) {
            throw Api.error(400, "invalid_firmware_metadata");
        }
    }

    static boolean powerAllows(Map<String, ?> reported) {
        Object battery = reported.get("battery_percent");
        return Boolean.TRUE.equals(reported.get("external_power")) || (battery instanceof Number number
                && number.longValue() > 70 && number.longValue() <= 100);
    }

    private static boolean eligible(FirmwareCatalog.Release release, Document reported) {
        return release.matches(reported) && release.release() > Api.number(reported.get("release"))
                && release.release() != Api.number(reported.getOrDefault("failed_release", 0));
    }
}
