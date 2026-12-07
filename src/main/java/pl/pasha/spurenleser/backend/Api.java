package pl.pasha.spurenleser.backend;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.json.JsonWriteFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.MathContext;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Date;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.springframework.http.ResponseEntity;

public final class Api {
    private static final ObjectMapper JSON = new ObjectMapper().enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .configure(JsonWriteFeature.WRITE_HEX_UPPER_CASE.mappedFeature(), false);
    private static final SecureRandom RANDOM = new SecureRandom();

    private Api() {
    }

    public static ApiException error(int status, String code) {
        return new ApiException(status, code);
    }

    public static String text(Map<String, ?> values, String name) {
        Object value = values.get(name);
        if (Objects.isNull(value)) {
            return "";
        }
        if (!(value instanceof String text)) {
            throw error(400, "invalid_json");
        }
        return text;
    }

    public static Map<String, Object> body(HttpServletRequest request, int limit, String... allowed) {
        String type = request.getContentType();
        if (Objects.isNull(type) || !type.split(";", 2)[0].equals("application/json")) {
            throw error(415, "json_required");
        }
        try {
            byte[] data = request.getInputStream().readNBytes(limit + 1);
            if (data.length > limit) {
                throw error(400, "invalid_json");
            }
            Object decoded = JSON.readValue(data, Object.class);
            if (!(decoded instanceof Map<?, ?> map)) {
                throw error(400, "invalid_json");
            }
            Set<String> names = Set.of(allowed);
            Map<String, Object> result = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!(entry.getKey() instanceof String name) || !names.contains(name)) {
                    throw error(400, "invalid_json");
                }
                result.put(name, entry.getValue());
            }
            return result;
        } catch (IOException exception) {
            throw error(400, "invalid_json");
        }
    }

    public static String bearer(HttpServletRequest request, String prefix) {
        String header = request.getHeader("Authorization");
        if (Objects.isNull(header)) {
            return "";
        }
        String[] parts = header.trim().split("\\s+");
        if (parts.length != 2 || !parts[0].equalsIgnoreCase("Bearer")
                || !parts[1].startsWith(prefix) || parts[1].length() > 128) {
            return "";
        }
        return parts[1];
    }

    public static long number(Object value) {
        if (!(value instanceof Number)) {
            throw new IllegalArgumentException("Expected integer");
        }
        try {
            return new BigDecimal(value.toString()).longValueExact();
        } catch (ArithmeticException | NumberFormatException exception) {
            throw new IllegalArgumentException("Expected integer");
        }
    }

    public static String secret(String prefix) {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return prefix + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static String digest(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
    }

    public static String json(Object value) {
        try {
            return JSON.writeValueAsString(value);
        } catch (JsonProcessingException exception) {
            throw new IllegalArgumentException("Cannot encode JSON", exception);
        }
    }

    public static ResponseEntity<Object> response(int status, Object body) {
        return ResponseEntity.status(status).body(publicJson(body));
    }

    public static Object publicJson(Object value) {
        if (value instanceof Date date) {
            return date.toInstant().toString();
        }
        if (value instanceof Instant instant) {
            return instant.toString();
        }
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> result = new LinkedHashMap<>();
            map.forEach((key, item) -> result.put(key.toString(), publicJson(item)));
            return result;
        }
        if (value instanceof Collection<?> items) {
            return items.stream().map(Api::publicJson).toList();
        }
        return value;
    }

    public static String eventHash(Map<String, Object> event) {
        StringBuilder json = new StringBuilder("{");
        for (String name : List.of("v", "device", "boot", "seq", "uptime_ms", "utc", "source", "type", "data")) {
            if (json.length() > 1) {
                json.append(',');
            }
            json.append(goString(name)).append(':');
            goValue(json, event.get(name), name.equals("data"));
        }
        return digest(json.append('}').toString());
    }

    private static String goString(String value) {
        return json(value).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
                .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029");
    }

    private static void goValue(StringBuilder output, Object value, boolean data) {
        if (Objects.isNull(value)) {
            output.append("null");
        } else if (value instanceof String text) {
            output.append(goString(text));
        } else if (value instanceof Boolean bool) {
            output.append(bool);
        } else if (value instanceof Number number) {
            output.append(goNumber(data ? number.doubleValue() : number));
        } else if (value instanceof Map<?, ?> map) {
            List<String> keys = new ArrayList<>();
            map.keySet().forEach(key -> keys.add((String) key));
            keys.sort((left, right) -> Arrays.compareUnsigned(left.getBytes(StandardCharsets.UTF_8), right.getBytes(StandardCharsets.UTF_8)));
            output.append('{');
            boolean first = true;
            for (String key : keys) {
                if (!first) {
                    output.append(',');
                }
                first = false;
                output.append(goString(key)).append(':');
                goValue(output, map.get(key), data);
            }
            output.append('}');
        } else if (value instanceof Collection<?> items) {
            output.append('[');
            boolean first = true;
            for (Object item : items) {
                if (!first) {
                    output.append(',');
                }
                first = false;
                goValue(output, item, data);
            }
            output.append(']');
        } else {
            throw new IllegalArgumentException("Invalid event data");
        }
    }

    private static String goNumber(Number number) {
        if (!(number instanceof Double) && !(number instanceof Float)) {
            return number.toString();
        }
        double value = number.doubleValue();
        if (!Double.isFinite(value)) {
            throw new IllegalArgumentException("Nonfinite number");
        }
        if (Double.doubleToRawLongBits(value) == Long.MIN_VALUE) {
            return "-0";
        }
        BigDecimal decimal = BigDecimal.valueOf(value).stripTrailingZeros();
        // Java keeps at least two significant digits for subnormal doubles; Go uses the shortest round-trip form.
        BigDecimal singleDigit = decimal.round(new MathContext(1));
        if (Double.compare(singleDigit.doubleValue(), value) == 0) {
            decimal = singleDigit.stripTrailingZeros();
        }
        if (value == 0 || (Math.abs(value) >= 1e-6 && Math.abs(value) < 1e21)) {
            return decimal.toPlainString();
        }
        String digits = decimal.unscaledValue().abs().toString();
        int exponent = digits.length() - decimal.scale() - 1;
        String mantissa = digits.substring(0, 1) + (digits.length() > 1 ? "." + digits.substring(1) : "");
        return (value < 0 ? "-" : "") + mantissa + "e" + (exponent >= 0 ? "+" : "") + exponent;
    }
}
