package com.mrgratitudemc.chunkvisa.core;

import com.mrgratitudemc.chunkvisa.spi.IpBindingMode;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Locale;
import java.util.UUID;

/**
 * Deterministic identity isolation, host normalization, and network fingerprint hashing
 * utilities for federated visitors.
 */
public final class IdentityIsolator {

    public static final UUID CHUNKVISA_NAMESPACE_UUID =
            UUID.nameUUIDFromBytes("com.mrgratitudemc.chunkvisa:namespace:v1".getBytes(StandardCharsets.UTF_8));

    private static final char[] BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567".toCharArray();
    private static final int MAX_USERNAME_LEN = 16;
    private static final int SUBNET_HASH_BYTES = 8;

    private IdentityIsolator() {
    }

    public static UUID deriveNamespaceUuidV5(String sourceId, String username) {
        if (sourceId == null || sourceId.isBlank()) {
            throw new IllegalArgumentException("sourceId must not be null or blank");
        }
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("username must not be null or blank");
        }
        ByteBuffer nsBuf = ByteBuffer.allocate(16).order(ByteOrder.BIG_ENDIAN);
        nsBuf.putLong(CHUNKVISA_NAMESPACE_UUID.getMostSignificantBits());
        nsBuf.putLong(CHUNKVISA_NAMESPACE_UUID.getLeastSignificantBits());

        byte[] nameBytes = (sourceId + ":" + username.toLowerCase(Locale.ROOT)).getBytes(StandardCharsets.UTF_8);

        byte[] hash;
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(nsBuf.array());
            sha1.update(nameBytes);
            hash = sha1.digest();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-1 MessageDigest is unavailable in this JVM", ex);
        }

        // RFC 4122 Section 4.3: version 5 (SHA-1) and variant 10xx
        hash[6] = (byte) ((hash[6] & 0x0F) | 0x50);
        hash[8] = (byte) ((hash[8] & 0x3F) | 0x80);

        ByteBuffer uuidBuf = ByteBuffer.wrap(hash, 0, 16).order(ByteOrder.BIG_ENDIAN);
        return new UUID(uuidBuf.getLong(), uuidBuf.getLong());
    }

    public static String isolateUsername(String prefix, String sourceId, String rawUsername) {
        if (rawUsername == null || rawUsername.isEmpty()) {
            throw new IllegalArgumentException("rawUsername must not be null or empty");
        }
        String effectivePrefix = prefix == null ? "~" : prefix.trim();
        if (!effectivePrefix.isEmpty() && !isValidPrefix(effectivePrefix)) {
            effectivePrefix = "~";
        }
        if (effectivePrefix.isEmpty()) {
            return rawUsername.length() <= MAX_USERNAME_LEN
                    ? rawUsername
                    : rawUsername.substring(0, MAX_USERNAME_LEN);
        }
        if (effectivePrefix.length() + rawUsername.length() <= MAX_USERNAME_LEN) {
            return effectivePrefix + rawUsername;
        }

        String effectiveSource = sourceId == null ? "" : sourceId;
        byte[] digest = sha256((effectiveSource + ":" + rawUsername.toLowerCase(Locale.ROOT))
                .getBytes(StandardCharsets.UTF_8));
        int bits = ((digest[0] & 0xFF) << 8) | (digest[1] & 0xFF);
        char c0 = BASE32_ALPHABET[(bits >>> 11) & 0x1F];
        char c1 = BASE32_ALPHABET[(bits >>> 6) & 0x1F];
        char c2 = BASE32_ALPHABET[(bits >>> 1) & 0x1F];
        String hash3 = new String(new char[]{c0, c1, c2});

        int keep = Math.max(1, MAX_USERNAME_LEN - effectivePrefix.length() - 4);
        String keptName = rawUsername.substring(0, Math.min(keep, rawUsername.length()));
        return effectivePrefix + keptName + "_" + hash3;
    }

    public static String normalizeVirtualHost(String rawHost) {
        if (rawHost == null || rawHost.isEmpty()) {
            return "";
        }
        String host = rawHost;
        int nulIdx = host.indexOf('\0');
        if (nulIdx >= 0) {
            host = host.substring(0, nulIdx);
        }
        int queryIdx = host.indexOf('?');
        if (queryIdx >= 0) {
            host = host.substring(0, queryIdx);
        }
        host = host.trim();
        while (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        if (host.length() >= 2 && host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        while (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        return host.toLowerCase(Locale.ROOT);
    }

    public static byte[] computeSubnetHash(InetAddress addr, IpBindingMode mode) {
        if (mode == null || mode == IpBindingMode.NONE || addr == null) {
            return new byte[SUBNET_HASH_BYTES];
        }
        byte[] raw = addr.getAddress();
        if (mode == IpBindingMode.SUBNET_V4_24_V6_64) {
            if (addr instanceof Inet4Address || raw.length == 4) {
                raw[3] = 0;
            } else if (raw.length == 16 && isIpv4MappedIpv6(raw)) {
                byte[] v4 = Arrays.copyOfRange(raw, 12, 16);
                v4[3] = 0;
                raw = v4;
            } else if (addr instanceof Inet6Address || raw.length == 16) {
                Arrays.fill(raw, 8, 16, (byte) 0);
            }
        }
        byte[] digest = sha256(raw);
        return Arrays.copyOf(digest, SUBNET_HASH_BYTES);
    }

    public static boolean isValidMinecraftUsername(String name) {
        if (name == null || name.isEmpty() || name.length() > MAX_USERNAME_LEN) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                return false;
            }
        }
        return true;
    }

    private static boolean isValidPrefix(String prefix) {
        if (prefix.length() > 8) {
            return false;
        }
        for (int i = 0; i < prefix.length(); i++) {
            char c = prefix.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                return false;
            }
        }
        return true;
    }

    private static boolean isIpv4MappedIpv6(byte[] raw) {
        for (int i = 0; i < 10; i++) {
            if (raw[i] != 0) {
                return false;
            }
        }
        return raw[10] == (byte) 0xFF && raw[11] == (byte) 0xFF;
    }

    private static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 MessageDigest is unavailable in this JVM", ex);
        }
    }
}
