package pl.pasha.spurenleser.backend;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;

final class FirmwareSignatures {
    static final String ALGORITHM = "ecdsa-p256-sha256";
    static final String KEY_ID = "spurtrak-ota-p256-v1";
    private static final String PUBLIC_KEY = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAENIL+6hpRQoSgtDltbP++QbxrH8uLriai9AzFt2MiSlA+6p5fI/u5Z7v2TshWT07u4+Qyc296Uimb+AQPgaTsuQ==";

    private FirmwareSignatures() { }

    static PublicKey trustedKey() {
        try {
            return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(PUBLIC_KEY)));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Invalid embedded firmware verification key", exception);
        }
    }

    static boolean verify(byte[] image, String signature, PublicKey key) {
        if (!signature.matches("[a-f0-9]{128}")) {
            return false;
        }
        try {
            Signature verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
            verifier.initVerify(key);
            verifier.update(image);
            return verifier.verify(HexFormat.of().parseHex(signature));
        } catch (GeneralSecurityException exception) {
            return false;
        }
    }
}
