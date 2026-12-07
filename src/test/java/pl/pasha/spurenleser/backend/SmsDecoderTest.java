package pl.pasha.spurenleser.backend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import org.bson.Document;
import org.junit.jupiter.api.Test;

class SmsDecoderTest {
    @Test
    void decodesUcs2AfterAllUploadChunksArrive() {
        String pdu = "00000B912120550521F30008621220210000000C041F04400438043204350442";
        String id = Api.digest(pdu);
        List<Document> chunks = new ArrayList<>();
        chunks.add(chunk(0, 2, pdu.substring(0, 30)));
        assertFalse(SmsDecoder.decode(id, chunks).getBoolean("complete"));
        chunks.add(chunk(1, 2, pdu.substring(30)));
        Document decoded = SmsDecoder.decode(id, chunks);
        assertTrue(decoded.getBoolean("complete"));
        assertEquals("+12025550123", decoded.getString("sender"));
        assertEquals("Привет", decoded.getString("text"));
        chunks.add(chunks.getFirst());
        assertEquals("Привет", SmsDecoder.decode(id, chunks).getString("text"));
        assertFalse(SmsDecoder.decode("0".repeat(64), chunks).getBoolean("complete"));
    }

    @Test
    void decodesAlphanumericSenderAndGsm7Extensions() {
        byte[] sender = pack(new int[] {83, 80, 85, 82});
        byte[] body = pack(new int[] {72, 105, 27, 101});
        String pdu = "000007D0" + HexFormat.of().withUpperCase().formatHex(sender)
                + "00006212202100000004" + HexFormat.of().withUpperCase().formatHex(body);
        Document decoded = SmsDecoder.decode(Api.digest(pdu), List.of(chunk(0, 1, pdu)));
        assertEquals("SPUR", decoded.getString("sender"));
        assertEquals("Hi€", decoded.getString("text"));
    }

    @Test
    void exposesRadioMultipartWithoutJoiningMessages() {
        String pdu = "00400B912120550521F30008621220210000000A050003420201041F0440";
        Document decoded = SmsDecoder.decode(Api.digest(pdu), List.of(chunk(0, 1, pdu)));
        assertEquals("Пр", decoded.getString("text"));
        assertEquals(2, decoded.getInteger("total"));
        assertEquals(1, decoded.getInteger("part"));
    }

    @Test
    void malformedCompletePduDoesNotCrashListing() {
        for (String pdu : List.of("", "00", "00000B91", "FF00", "ZZ")) {
            Document decoded = SmsDecoder.decode(Api.digest(pdu), List.of(chunk(0, 1, pdu)));
            assertTrue(decoded.getBoolean("complete"));
            assertEquals("Неподдерживаемый формат SMS", decoded.getString("text"));
        }
    }

    private static Document chunk(int part, int total, String pdu) {
        return new Document("received_at", new Date()).append("data", new Document("part", part).append("total", total).append("pdu", pdu));
    }

    private static byte[] pack(int[] septets) {
        byte[] result = new byte[(septets.length * 7 + 7) / 8];
        for (int i = 0; i < septets.length; i++) {
            int bit = i * 7;
            result[bit / 8] |= (byte) (septets[i] << (bit % 8));
            if (bit % 8 > 1) {
                result[bit / 8 + 1] |= (byte) (septets[i] >> (8 - bit % 8));
            }
        }
        return result;
    }
}
