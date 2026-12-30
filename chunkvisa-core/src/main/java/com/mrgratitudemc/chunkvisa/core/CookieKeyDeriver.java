package com.mrgratitudemc.chunkvisa.core;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;

/**
 * Derives deterministic per-issuer, per-audience Minecraft cookie keys.
 */
public final class CookieKeyDeriver {

    public static final String NAMESPACE = "chunkvisa";
    private static final String HMAC_ALGORITHM = "HmacSHA256";

    private CookieKeyDeriver() {
    }

    public static String deriveKeyPath(byte[] issuerPublicKeyEncoded, String targetAud) {
        if (issuerPublicKeyEncoded == null || issuerPublicKeyEncoded.length == 0) {
            throw new IllegalArgumentException("issuerPublicKeyEncoded must not be null or empty");
        }
        if (targetAud == null || targetAud.isBlank()) {
            throw new IllegalArgumentException("targetAud must not be null or blank");
        }
        String normalizedAud = targetAud.trim().toLowerCase(Locale.ROOT);
        byte[] digest = hmacSha256(issuerPublicKeyEncoded, normalizedAud.getBytes(StandardCharsets.UTF_8));
        return "tk_" + Ed25519KeySupport.toHex(digest).substring(0, 16);
    }

    public static String deriveFullKey(byte[] issuerPublicKeyEncoded, String targetAud) {
        return NAMESPACE + ":" + deriveKeyPath(issuerPublicKeyEncoded, targetAud);
    }

    private static byte[] hmacSha256(byte[] keyBytes, byte[] data) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(keyBytes, HMAC_ALGORITHM));
            return mac.doFinal(data);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("HmacSHA256 is unavailable in this JVM", ex);
        } catch (InvalidKeyException ex) {
            throw new IllegalArgumentException("Invalid HMAC key material", ex);
        }
    }
}
