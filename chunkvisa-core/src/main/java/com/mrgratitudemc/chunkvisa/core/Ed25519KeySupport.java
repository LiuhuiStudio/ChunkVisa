package com.mrgratitudemc.chunkvisa.core;

import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;

/**
 * JDK 21 Ed25519 cryptographic utilities for key generation, encoding, fingerprinting,
 * signing, and signature verification.
 */
public final class Ed25519KeySupport {

    private static final String ALGORITHM = "Ed25519";
    private static final int KID_BYTES = 8;
    private static final int SIGNATURE_BYTES = 64;
    private static final HexFormat LOWER_HEX = HexFormat.of();

    private Ed25519KeySupport() {
    }

    public static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("Ed25519 KeyPairGenerator is unavailable in this JVM", ex);
        }
    }

    public static byte[] computeKid(PublicKey publicKey) {
        Objects.requireNonNull(publicKey, "publicKey");
        byte[] encoded = publicKey.getEncoded();
        if (encoded == null || encoded.length == 0) {
            throw new IllegalArgumentException("Public key does not provide an encoded representation");
        }
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] digest = sha256.digest(encoded);
            return Arrays.copyOf(digest, KID_BYTES);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 MessageDigest is unavailable in this JVM", ex);
        }
    }

    public static String encodePublicKeyBase64(PublicKey publicKey) {
        Objects.requireNonNull(publicKey, "publicKey");
        byte[] encoded = publicKey.getEncoded();
        if (encoded == null || encoded.length == 0) {
            throw new IllegalArgumentException("Public key does not provide an encoded representation");
        }
        return Base64.getEncoder().encodeToString(encoded);
    }

    public static PublicKey decodePublicKeyBase64(String base64OrPem) {
        byte[] der = decodePemOrBase64(base64OrPem, "public key");
        try {
            KeyFactory keyFactory = KeyFactory.getInstance(ALGORITHM);
            return keyFactory.generatePublic(new X509EncodedKeySpec(der));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("Ed25519 KeyFactory is unavailable in this JVM", ex);
        } catch (InvalidKeySpecException ex) {
            throw new IllegalArgumentException("Invalid Ed25519 X.509 public key", ex);
        }
    }

    public static String encodePrivateKeyBase64(PrivateKey privateKey) {
        Objects.requireNonNull(privateKey, "privateKey");
        byte[] encoded = privateKey.getEncoded();
        if (encoded == null || encoded.length == 0) {
            throw new IllegalArgumentException("Private key does not provide an encoded representation");
        }
        return Base64.getEncoder().encodeToString(encoded);
    }

    public static PrivateKey decodePrivateKeyBase64(String base64OrPem) {
        byte[] der = decodePemOrBase64(base64OrPem, "private key");
        try {
            KeyFactory keyFactory = KeyFactory.getInstance(ALGORITHM);
            return keyFactory.generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("Ed25519 KeyFactory is unavailable in this JVM", ex);
        } catch (InvalidKeySpecException ex) {
            throw new IllegalArgumentException("Invalid Ed25519 PKCS#8 private key", ex);
        }
    }

    public static String toHex(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return "";
        }
        return LOWER_HEX.formatHex(bytes);
    }

    public static byte[] sign(PrivateKey privateKey, byte[] data) {
        Objects.requireNonNull(privateKey, "privateKey");
        Objects.requireNonNull(data, "data");
        try {
            Signature signer = Signature.getInstance(ALGORITHM);
            signer.initSign(privateKey);
            signer.update(data);
            return signer.sign();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("Ed25519 Signature is unavailable in this JVM", ex);
        } catch (InvalidKeyException | SignatureException ex) {
            throw new IllegalArgumentException("Failed to sign payload with Ed25519 private key", ex);
        }
    }

    public static boolean verify(PublicKey publicKey, byte[] data, byte[] signature) {
        if (publicKey == null || data == null || signature == null || signature.length != SIGNATURE_BYTES) {
            return false;
        }
        try {
            Signature verifier = Signature.getInstance(ALGORITHM);
            verifier.initVerify(publicKey);
            verifier.update(data);
            return verifier.verify(signature);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("Ed25519 Signature is unavailable in this JVM", ex);
        } catch (InvalidKeyException | SignatureException ex) {
            return false;
        }
    }

    private static byte[] decodePemOrBase64(String raw, String label) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Encoded " + label + " must not be null or blank");
        }
        StringBuilder cleaned = new StringBuilder(raw.length());
        String[] lines = raw.split("\\R");
        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            if (trimmed.startsWith("-----BEGIN ") && trimmed.endsWith("-----")) {
                continue;
            }
            if (trimmed.startsWith("-----END ") && trimmed.endsWith("-----")) {
                continue;
            }
            for (int i = 0; i < trimmed.length(); i++) {
                char c = trimmed.charAt(i);
                if (!Character.isWhitespace(c)) {
                    cleaned.append(c);
                }
            }
        }
        if (cleaned.isEmpty()) {
            throw new IllegalArgumentException("Encoded " + label + " contains no key payload");
        }
        try {
            return Base64.getDecoder().decode(cleaned.toString());
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Malformed Base64 in " + label, ex);
        }
    }
}
