package pl.pasha.spurenleser.backend;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ApiCompatibilityTest {
    @Test
    void hashesMatchGoEncodingJsonGoldenFixtures() {
        golden("{\"integer\":9007199254740993,\"minus_zero\":-0.0}",
                "23a007eab30e7760ba605e60142e2ea37bc40d7b93c13785d511af442269c650");
        golden("{\"text\":\"\\u0000\\u0001\\u000b\\u000e\\u001f\\b\\f\\n\\r\\t<>&\\u2028\\u2029Ж😀\",\"\\ue000\":1,\"😀\":2}",
                "13acf5c49a03d4dbea7bc8f7c66c8552f3e2fda733605c6a006eff21d55deb4a");
        golden("{\"min\":5e-324,\"max\":1.7976931348623157e308,\"normal\":2.2250738585072014e-308,"
                        + "\"precise\":1.0000000000000002,\"tiny\":1e-7,\"boundary\":1e-6,\"large\":1e20,\"huge\":1e21}",
                "3ab78372c409df49a4120d5e7238cf38f404bf978e59dbf37b33a07584434665");
        golden("{\"nested\":[null,true,{\"value\":-0.0,\"exponent\":1e23}],\"rounded\":1000000000000000100}",
                "23a1001e7b247a7e8b316ac4f959903b82d4cd7911ae949e740b4b0042670d3a");
    }

    @Test
    void strictBodiesRejectUnknownTrailingOversizedAndNonObjectInputs() {
        for (String body : new String[]{"{} {}", "[]", "null", "{\"unknown\":1}", "{\"data\":NaN}"}) {
            assertThrows(ApiException.class, () -> Api.body(request(body), 1024, "data"));
        }
        assertThrows(ApiException.class, () -> Api.body(request("{\"data\":1}"), 5, "data"));
        MockHttpServletRequest wrongType = request("{}");
        wrongType.setContentType("text/plain");
        assertThrows(ApiException.class, () -> Api.body(wrongType, 1024));
        assertEquals(Long.MAX_VALUE, Api.number(Long.MAX_VALUE));
        assertThrows(IllegalArgumentException.class, () -> Api.number(1.5));
        assertThrows(IllegalArgumentException.class, () -> Api.number("1"));
        assertThrows(IllegalArgumentException.class, () -> Api.number(Double.POSITIVE_INFINITY));
    }

    private static void golden(String data, String expected) {
        String json = "{\"v\":1,\"device\":\"000000000001\",\"boot\":\"0123456789abcdef0123456789abcdef\","
                + "\"seq\":9007199254740993,\"uptime_ms\":9223372036854775807,\"utc\":null,"
                + "\"source\":\"device\",\"type\":\"battery\",\"data\":" + data + "}";
        Map<String, Object> event = Api.body(request(json), 4096,
                "v", "device", "boot", "seq", "uptime_ms", "utc", "source", "type", "data");
        assertEquals(expected, Api.eventHash(event), data);
    }

    private static MockHttpServletRequest request(String body) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setContentType("application/json");
        request.setContent(body.getBytes(StandardCharsets.UTF_8));
        return request;
    }
}
