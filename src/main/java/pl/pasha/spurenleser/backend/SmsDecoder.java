package pl.pasha.spurenleser.backend;

import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.bson.Document;

final class SmsDecoder {
    private static final String ALPHABET = "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\u001bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";

    private SmsDecoder() {
    }

    static Document decode(String id, List<Document> events) {
        Document message = new Document("id", id).append("sender", "").append("text", "Сообщение ещё загружается")
                .append("part", 1).append("total", 1).append("complete", false);
        Map<Integer, String> chunks = new HashMap<>();
        int total = 0;
        for (Document event : events) {
            Date received = event.getDate("received_at");
            if (Objects.nonNull(received) && (Objects.isNull(message.getDate("received_at")) || received.before(message.getDate("received_at")))) {
                message.put("received_at", received);
            }
            Document data = event.get("data", Document.class);
            try {
                int part = Math.toIntExact(Api.number(data.get("part")));
                int count = Math.toIntExact(Api.number(data.get("total")));
                if (count < 1 || count > 5 || part < 0 || part >= count || !(data.get("pdu") instanceof String value) || value.length() > 120) {
                    continue;
                }
                if (total != 0 && total != count) {
                    return message;
                }
                total = count;
                chunks.put(part, value);
            } catch (IllegalArgumentException | ArithmeticException exception) {
                continue;
            }
        }
        if (total == 0 || chunks.size() != total) {
            return message;
        }
        StringBuilder encoded = new StringBuilder();
        for (int i = 0; i < total; i++) {
            encoded.append(chunks.get(i));
        }
        if (!Api.digest(encoded.toString()).equals(id)) {
            return message;
        }
        message.put("complete", true);
        message.put("text", "Неподдерживаемый формат SMS");
        try {
            decodePdu(HexFormat.of().parseHex(encoded), message);
        } catch (IllegalArgumentException | IndexOutOfBoundsException | DateTimeException exception) {
            return message;
        }
        return message;
    }

    private static void decodePdu(byte[] raw, Document message) {
        int offset = 1 + Byte.toUnsignedInt(raw[0]);
        int flags = Byte.toUnsignedInt(raw[offset++]);
        if ((flags & 3) != 0) {
            return;
        }
        int addressLength = Byte.toUnsignedInt(raw[offset++]);
        int ton = (raw[offset++] >> 4) & 7;
        String sender;
        if (ton == 5) {
            sender = gsm7(raw, offset * 8, addressLength * 4 / 7);
        } else {
            StringBuilder number = new StringBuilder(ton == 1 ? "+" : "");
            for (int i = 0; i < addressLength; i++) {
                int digit = (raw[offset + i / 2] >> ((i % 2) * 4)) & 15;
                if (digit >= 15) {
                    throw new IllegalArgumentException("invalid address");
                }
                number.append("0123456789*#abc".charAt(digit));
            }
            sender = number.toString();
        }
        offset += (addressLength + 1) / 2;
        offset++;
        int dcs = Byte.toUnsignedInt(raw[offset++]);
        int year = decimal(raw[offset++]);
        int month = decimal(raw[offset++]);
        int day = decimal(raw[offset++]);
        int hour = decimal(raw[offset++]);
        int minute = decimal(raw[offset++]);
        int second = decimal(raw[offset++]);
        int zone = raw[offset++];
        int zoneMinutes = decimal((byte) (zone & ~8)) * 15 * ((zone & 8) == 0 ? 1 : -1);
        Date sent = Date.from(LocalDateTime.of(year < 70 ? year + 2000 : year + 1900, 1, 1, 0, 0)
                .plusMonths(month - 1L).plusDays(day - 1L).plusHours(hour).plusMinutes(minute).plusSeconds(second)
                .toInstant(ZoneOffset.UTC).minusSeconds(zoneMinutes * 60L));
        int length = Byte.toUnsignedInt(raw[offset++]);
        int coding = (dcs & 0xc0) == 0 ? (dcs >> 2) & 3 : (dcs & 0xf0) == 0xe0 ? 2 : (dcs & 0xf0) == 0xf0 ? (dcs >> 2) & 1 : 0;
        int byteLength = coding == 0 ? (length * 7 + 7) / 8 : length;
        if (offset + byteLength > raw.length || ((dcs & 0xc0) == 0 && (dcs & 0x20) != 0)) {
            return;
        }
        int headerBytes = 0;
        if ((flags & 0x40) != 0) {
            headerBytes = 1 + Byte.toUnsignedInt(raw[offset]);
            if (headerBytes > byteLength) {
                return;
            }
            for (int i = offset + 1; i < offset + headerBytes;) {
                int kind = Byte.toUnsignedInt(raw[i++]);
                int size = Byte.toUnsignedInt(raw[i++]);
                if (i + size > offset + headerBytes) {
                    return;
                }
                if ((kind == 0 && size == 3) || (kind == 8 && size == 4)) {
                    message.put("total", Byte.toUnsignedInt(raw[i + size - 2]));
                    message.put("part", Byte.toUnsignedInt(raw[i + size - 1]));
                }
                i += size;
            }
        }
        message.put("sender", sender);
        message.put("sent_at", sent);
        if (coding == 0) {
            int headerSeptets = (headerBytes * 8 + 6) / 7;
            message.put("text", gsm7(raw, offset * 8 + headerSeptets * 7, length - headerSeptets));
        } else if (coding == 2 && (length - headerBytes) % 2 == 0) {
            message.put("text", new String(raw, offset + headerBytes, length - headerBytes, StandardCharsets.UTF_16BE));
        } else if (coding == 1) {
            message.put("text", new String(raw, offset + headerBytes, length - headerBytes, StandardCharsets.UTF_8));
        }
    }

    private static int decimal(byte value) {
        int low = value & 15;
        int high = (value >> 4) & 15;
        if (low > 9 || high > 9) {
            throw new IllegalArgumentException("invalid timestamp");
        }
        return low * 10 + high;
    }

    private static String gsm7(byte[] raw, int bit, int count) {
        StringBuilder text = new StringBuilder();
        boolean escaped = false;
        for (int i = 0; i < count; i++, bit += 7) {
            int value = Byte.toUnsignedInt(raw[bit / 8]) >> (bit % 8);
            if (bit % 8 > 1) {
                value |= Byte.toUnsignedInt(raw[bit / 8 + 1]) << (8 - bit % 8);
            }
            value &= 127;
            if (escaped) {
                text.append(switch (value) {
                    case 10 -> '\f';
                    case 20 -> '^';
                    case 40 -> '{';
                    case 41 -> '}';
                    case 47 -> '\\';
                    case 60 -> '[';
                    case 61 -> '~';
                    case 62 -> ']';
                    case 64 -> '|';
                    case 101 -> '€';
                    default -> ' ';
                });
                escaped = false;
            } else if (value == 27) {
                escaped = true;
            } else {
                text.append(ALPHABET.charAt(value));
            }
        }
        return text.toString();
    }
}
