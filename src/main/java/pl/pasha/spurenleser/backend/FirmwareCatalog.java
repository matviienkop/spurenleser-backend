package pl.pasha.spurenleser.backend;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

@Component
public class FirmwareCatalog {
    private static final int MAX_IMAGE_BYTES = 16 * 1024 * 1024;
    private static final int MAX_CATALOG_BYTES = 1024 * 1024;
    private static final ObjectMapper JSON = new ObjectMapper().enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private final Path directory;
    private final PublicKey signingKey;
    private static final Set<String> BASE_FIELDS = Set.of("board_id", "chip", "layout_id", "project_name", "version",
            "release", "sha256", "size", "file");
    private static final Set<String> SIGNED_FIELDS;

    static {
        Set<String> fields = new HashSet<>(BASE_FIELDS);
        fields.addAll(Set.of("signature_algorithm", "key_id", "signature"));
        SIGNED_FIELDS = Set.copyOf(fields);
    }

    public record Release(String boardId, String chip, String layoutId, String projectName, String version,
            long release, String sha256, int size, String file, String signatureAlgorithm, String keyId, String signature) {
        Map<String, Object> manifest() {
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("board_id", boardId);
            result.put("chip", chip);
            result.put("layout_id", layoutId);
            result.put("project_name", projectName);
            result.put("version", version);
            result.put("release", release);
            result.put("sha256", sha256);
            result.put("size", size);
            result.put("file", file);
            result.put("download_path", "/v1/device/firmware/" + sha256 + "/image");
            if (!signature.isEmpty()) {
                result.put("signature_algorithm", signatureAlgorithm);
                result.put("key_id", keyId);
                result.put("signature", signature);
            }
            return result;
        }

        boolean matches(Map<String, ?> identity) {
            return boardId.equals(identity.get("board_id")) && chip.equals(identity.get("chip"))
                    && layoutId.equals(identity.get("layout_id")) && projectName.equals(identity.get("project_name"));
        }
    }

    @Autowired
    public FirmwareCatalog(@Value("${FIRMWARE_DIRECTORY:}") String directory) {
        this(directory, FirmwareSignatures.trustedKey());
    }

    FirmwareCatalog(String directory, PublicKey signingKey) {
        this.directory = directory.isBlank() ? null : Path.of(directory).toAbsolutePath().normalize();
        this.signingKey = Objects.requireNonNull(signingKey);
    }

    public List<Release> releases() {
        if (Objects.isNull(directory)) {
            return List.of();
        }
        if (Files.notExists(directory.resolve("catalog.json"), LinkOption.NOFOLLOW_LINKS)) {
            return List.of();
        }
        try {
            byte[] data = readSafe("catalog.json", MAX_CATALOG_BYTES);
            List<Map<String, Object>> rows = JSON.readValue(data, new TypeReference<>() { });
            List<Release> result = new ArrayList<>();
            Set<String> releaseIds = new HashSet<>();
            Set<String> hashes = new HashSet<>();
            for (Map<String, Object> row : rows) {
                if (!row.keySet().equals(BASE_FIELDS) && !row.keySet().equals(SIGNED_FIELDS)) {
                    throw new IllegalArgumentException("Invalid catalog fields");
                }
                String board = identifier(row.get("board_id"));
                String chip = identifier(row.get("chip"));
                String layout = identifier(row.get("layout_id"));
                String project = identifier(row.get("project_name"));
                String version = identifier(row.get("version"));
                long release = integer(row.get("release"));
                long size = integer(row.get("size"));
                String hash = Api.text(row, "sha256");
                String file = Api.text(row, "file");
                if (release <= 0 || size <= 0 || size > MAX_IMAGE_BYTES || !hash.matches("[a-f0-9]{64}")
                        || !file.equals(hash + ".bin") || !releaseIds.add(board + ":" + release)
                        || !hashes.add(hash)) {
                    throw new IllegalArgumentException("Invalid release");
                }
                String signature = "";
                if (row.keySet().equals(SIGNED_FIELDS)) {
                    signature = Api.text(row, "signature");
                    if (!FirmwareSignatures.ALGORITHM.equals(row.get("signature_algorithm"))
                            || !FirmwareSignatures.KEY_ID.equals(row.get("key_id")) || !signature.matches("[a-f0-9]{128}")) {
                        throw new IllegalArgumentException("Invalid firmware signature metadata");
                    }
                }
                if (signature.isEmpty() && release > 800) {
                    throw new IllegalArgumentException("Unsigned firmware release");
                }
                result.add(new Release(board, chip, layout, project, version, release, hash, (int) size, file,
                        signature.isEmpty() ? "" : FirmwareSignatures.ALGORITHM,
                        signature.isEmpty() ? "" : FirmwareSignatures.KEY_ID, signature));
            }
            return List.copyOf(result);
        } catch (IOException | RuntimeException exception) {
            throw Api.error(503, "firmware_unavailable");
        }
    }

    public byte[] image(Release release) {
        try {
            byte[] image = readSafe(release.file(), release.size());
            String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
            if (image.length != release.size() || !hash.equals(release.sha256())) {
                throw new IllegalArgumentException("Invalid firmware image");
            }
            if (!release.signature().isEmpty() && !FirmwareSignatures.verify(image, release.signature(), signingKey)) {
                throw new IllegalArgumentException("Invalid firmware signature");
            }
            return image;
        } catch (IOException | NoSuchAlgorithmException | RuntimeException exception) {
            throw Api.error(503, "firmware_unavailable");
        }
    }

    private byte[] readSafe(String filename, int limit) throws IOException {
        if (Objects.isNull(directory) || !filename.matches("catalog\\.json|[a-f0-9]{64}\\.bin")) {
            throw new IOException("Invalid artifact path");
        }
        Path realDirectory = directory.toRealPath();
        Path path = directory.resolve(filename);
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(path)
                || !path.toRealPath().getParent().equals(realDirectory)) {
            throw new IOException("Invalid artifact path");
        }
        try (InputStream input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = input.readNBytes(limit + 1);
            if (bytes.length > limit) {
                throw new IOException("Artifact too large");
            }
            return bytes;
        }
    }

    static String identifier(Object value) {
        if (!(value instanceof String text) || !text.matches("[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}")) {
            throw new IllegalArgumentException("Invalid firmware identifier");
        }
        return text;
    }

    static long integer(Object value) {
        if (!(value instanceof Integer) && !(value instanceof Long)) {
            throw new IllegalArgumentException("Invalid firmware integer");
        }
        return ((Number) value).longValue();
    }
}
