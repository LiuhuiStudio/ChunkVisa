package com.mrgratitudemc.chunkvisa.core;

import com.mrgratitudemc.chunkvisa.spi.VisaTicket;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Strict big-endian binary codec and Ed25519 signer/verifier for ChunkVisa Transfer Tickets V1.
 */
public final class TicketWireCodec {

    private static final byte[] DST = "CHUNKVISA-TRANSFER-TICKET-V1\0".getBytes(StandardCharsets.US_ASCII);

    public static byte[] domainSeparationTag() {
        return Arrays.copyOf(DST, DST.length);
    }
    public static final int MIN_WIRE_BYTES = 128;
    public static final int MAX_WIRE_BYTES = 512;
    public static final int MAX_TTL_SECONDS = 30;
    public static final int DEFAULT_TTL_SECONDS = 15;
    public static final int MAX_CLOCK_SKEW_SECONDS = 5;

    private static final int KID_BYTES = 8;
    private static final int NONCE_BYTES = 16;
    private static final int SUBNET_HASH_BYTES = 8;
    private static final int SIGNATURE_BYTES = 64;
    private static final int MAX_GROUP_TAGS = 8;
    private static final int MAX_HOST_BYTES = 128;
    private static final int MAX_ISSUER_OR_AUD_BYTES = 32;
    private static final int MAX_IDENTIFIER_BYTES = 16;

    private static final Pattern SAFE_IDENTIFIER_PATTERN = Pattern.compile("^[a-z0-9_-]{1,16}$");
    private static final Pattern ISSUER_OR_AUD_PATTERN = Pattern.compile("^[a-zA-Z0-9._-]{1,32}$");
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private TicketWireCodec() {
    }

    public record DecodedFrame(VisaTicket ticket, byte[] signedBody) {
        public DecodedFrame {
            Objects.requireNonNull(ticket, "ticket");
            Objects.requireNonNull(signedBody, "signedBody");
            signedBody = Arrays.copyOf(signedBody, signedBody.length);
        }

        @Override
        public byte[] signedBody() {
            return Arrays.copyOf(signedBody, signedBody.length);
        }
    }

    public static boolean isValidSafeIdentifier(String raw) {
        return raw != null && SAFE_IDENTIFIER_PATTERN.matcher(raw).matches();
    }

    public static boolean isValidIssuerOrAudId(String raw) {
        return raw != null && ISSUER_OR_AUD_PATTERN.matcher(raw).matches();
    }

    public static byte[] encodeAndSign(
            PrivateKey privateKey,
            PublicKey publicKey,
            int flags,
            String sourceId,
            String targetAud,
            String targetHost,
            int targetPort,
            String username,
            UUID upstreamUuid,
            List<String> groupTags,
            String badgeId,
            byte[] subnetHash,
            long issuedAtSec,
            int ttlSeconds
    ) {
        Objects.requireNonNull(privateKey, "privateKey");
        Objects.requireNonNull(publicKey, "publicKey");
        Objects.requireNonNull(upstreamUuid, "upstreamUuid");

        if ((flags & ~0xFF) != 0) {
            throw new IllegalArgumentException("flags must fit in uint8: " + flags);
        }
        if (issuedAtSec <= 0L) {
            throw new IllegalArgumentException("issuedAtSec must be positive: " + issuedAtSec);
        }
        if (ttlSeconds < 1 || ttlSeconds > MAX_TTL_SECONDS) {
            throw new IllegalArgumentException("ttlSeconds out of range [1, " + MAX_TTL_SECONDS + "]: " + ttlSeconds);
        }
        if (targetPort < 1 || targetPort > 65535) {
            throw new IllegalArgumentException("targetPort out of range [1, 65535]: " + targetPort);
        }
        if (!isValidIssuerOrAudId(sourceId)) {
            throw new IllegalArgumentException("Invalid sourceId: " + sourceId);
        }
        if (!isValidIssuerOrAudId(targetAud)) {
            throw new IllegalArgumentException("Invalid targetAud: " + targetAud);
        }
        String normalizedHost = IdentityIsolator.normalizeVirtualHost(targetHost);
        if (!isValidNormalizedAsciiHost(normalizedHost)) {
            throw new IllegalArgumentException("Invalid targetHost: " + targetHost);
        }
        if (!IdentityIsolator.isValidMinecraftUsername(username)) {
            throw new IllegalArgumentException("Invalid Minecraft username: " + username);
        }

        List<String> safeGroups = groupTags == null ? List.of() : groupTags;
        if (safeGroups.size() > MAX_GROUP_TAGS) {
            throw new IllegalArgumentException("Too many group tags (max " + MAX_GROUP_TAGS + "): " + safeGroups.size());
        }
        for (String tag : safeGroups) {
            if (!isValidSafeIdentifier(tag)) {
                throw new IllegalArgumentException("Invalid group tag: " + tag);
            }
        }

        String safeBadge = badgeId == null ? "" : badgeId;
        if (!safeBadge.isEmpty() && !isValidSafeIdentifier(safeBadge)) {
            throw new IllegalArgumentException("Invalid badgeId: " + badgeId);
        }

        byte[] effectiveSubnetHash;
        if (subnetHash == null) {
            effectiveSubnetHash = new byte[SUBNET_HASH_BYTES];
        } else if (subnetHash.length == SUBNET_HASH_BYTES) {
            effectiveSubnetHash = Arrays.copyOf(subnetHash, SUBNET_HASH_BYTES);
        } else {
            throw new IllegalArgumentException("subnetHash must be null or 8 bytes, got " + subnetHash.length);
        }

        long expiresAtSec;
        try {
            expiresAtSec = Math.addExact(issuedAtSec, ttlSeconds);
        } catch (ArithmeticException ex) {
            throw new IllegalArgumentException("Timestamp overflow computing expiresAtSec", ex);
        }

        byte[] kid = Ed25519KeySupport.computeKid(publicKey);
        byte[] nonce = new byte[NONCE_BYTES];
        SECURE_RANDOM.nextBytes(nonce);

        byte[] bodyBytes = encodeBody(
                flags,
                kid,
                nonce,
                issuedAtSec,
                expiresAtSec,
                sourceId,
                targetAud,
                normalizedHost,
                targetPort,
                username,
                upstreamUuid,
                safeGroups,
                safeBadge,
                effectiveSubnetHash
        );

        int totalLen = bodyBytes.length + SIGNATURE_BYTES;
        if (totalLen < MIN_WIRE_BYTES || totalLen > MAX_WIRE_BYTES) {
            throw new IllegalArgumentException(
                    "Encoded ticket size " + totalLen + " outside [" + MIN_WIRE_BYTES + ", " + MAX_WIRE_BYTES + "]"
            );
        }

        byte[] signature = Ed25519KeySupport.sign(privateKey, prependDst(bodyBytes));
        if (signature.length != SIGNATURE_BYTES) {
            throw new IllegalStateException("Unexpected Ed25519 signature length: " + signature.length);
        }

        byte[] wire = new byte[totalLen];
        System.arraycopy(bodyBytes, 0, wire, 0, bodyBytes.length);
        System.arraycopy(signature, 0, wire, bodyBytes.length, SIGNATURE_BYTES);
        return wire;
    }

    public static DecodedFrame decodeFrame(byte[] wireBytes) {
        if (wireBytes == null) {
            throw new IllegalArgumentException("wireBytes must not be null");
        }
        if (wireBytes.length < MIN_WIRE_BYTES || wireBytes.length > MAX_WIRE_BYTES) {
            throw new IllegalArgumentException(
                    "Wire ticket length " + wireBytes.length + " outside [" + MIN_WIRE_BYTES + ", " + MAX_WIRE_BYTES + "]"
            );
        }

        int bodyLen = wireBytes.length - SIGNATURE_BYTES;
        ByteBuffer buf = ByteBuffer.wrap(wireBytes, 0, bodyLen).order(ByteOrder.BIG_ENDIAN);

        int version = readUnsignedByte(buf, "version");
        if (version != VisaTicket.MAGIC_VERSION_V1) {
            throw new IllegalArgumentException("Unsupported ticket wire version: " + version);
        }
        int flags = readUnsignedByte(buf, "flags");
        byte[] kid = readFixedBytes(buf, KID_BYTES, "kid");
        byte[] nonce = readFixedBytes(buf, NONCE_BYTES, "nonce");
        long issuedAtSec = readLong(buf, "issuedAtSec");
        long expiresAtSec = readLong(buf, "expiresAtSec");

        if (issuedAtSec <= 0L) {
            throw new IllegalArgumentException("Ticket issuedAtSec must be positive");
        }
        if (expiresAtSec <= issuedAtSec) {
            throw new IllegalArgumentException("Ticket expiresAtSec must be greater than issuedAtSec");
        }
        long ttl;
        try {
            ttl = Math.subtractExact(expiresAtSec, issuedAtSec);
        } catch (ArithmeticException ex) {
            throw new IllegalArgumentException("Ticket TTL overflow", ex);
        }
        if (ttl > MAX_TTL_SECONDS) {
            throw new IllegalArgumentException("Ticket TTL exceeds MAX_TTL_SECONDS: " + ttl);
        }

        String sourceId = readUtf8Field(buf, 1, MAX_ISSUER_OR_AUD_BYTES, "sourceId");
        if (!isValidIssuerOrAudId(sourceId)) {
            throw new IllegalArgumentException("Invalid sourceId in ticket frame");
        }

        String targetAud = readUtf8Field(buf, 1, MAX_ISSUER_OR_AUD_BYTES, "targetAud");
        if (!isValidIssuerOrAudId(targetAud)) {
            throw new IllegalArgumentException("Invalid targetAud in ticket frame");
        }

        String targetHost = readAsciiField(buf, 1, MAX_HOST_BYTES, "targetHost");
        if (!isValidNormalizedAsciiHost(targetHost)) {
            throw new IllegalArgumentException("Invalid or non-canonical targetHost in ticket frame");
        }

        int targetPort = readUnsignedShort(buf, "targetPort");
        if (targetPort < 1 || targetPort > 65535) {
            throw new IllegalArgumentException("Invalid targetPort in ticket frame: " + targetPort);
        }

        String username = readUtf8Field(buf, 1, MAX_IDENTIFIER_BYTES, "username");
        if (!IdentityIsolator.isValidMinecraftUsername(username)) {
            throw new IllegalArgumentException("Invalid username in ticket frame");
        }

        long uuidMsb = readLong(buf, "upstreamUuid.msb");
        long uuidLsb = readLong(buf, "upstreamUuid.lsb");
        UUID upstreamUuid = new UUID(uuidMsb, uuidLsb);

        int groupCount = readUnsignedByte(buf, "groupCount");
        if (groupCount > MAX_GROUP_TAGS) {
            throw new IllegalArgumentException("groupCount exceeds maximum: " + groupCount);
        }
        List<String> groupTags = new ArrayList<>(groupCount);
        for (int i = 0; i < groupCount; i++) {
            String tag = readUtf8Field(buf, 1, MAX_IDENTIFIER_BYTES, "groupTag");
            if (!isValidSafeIdentifier(tag)) {
                throw new IllegalArgumentException("Invalid groupTag in ticket frame");
            }
            groupTags.add(tag);
        }

        String badgeId = readUtf8Field(buf, 0, MAX_IDENTIFIER_BYTES, "badgeId");
        if (!badgeId.isEmpty() && !isValidSafeIdentifier(badgeId)) {
            throw new IllegalArgumentException("Invalid badgeId in ticket frame");
        }

        byte[] subnetHash = readFixedBytes(buf, SUBNET_HASH_BYTES, "subnetHash");

        if (buf.hasRemaining()) {
            throw new IllegalArgumentException("Unexpected trailing bytes in ticket body: " + buf.remaining());
        }

        byte[] signedBody = Arrays.copyOfRange(wireBytes, 0, bodyLen);
        byte[] signature = Arrays.copyOfRange(wireBytes, bodyLen, wireBytes.length);

        VisaTicket ticket = new VisaTicket(
                version,
                flags,
                kid,
                nonce,
                issuedAtSec,
                expiresAtSec,
                sourceId,
                targetAud,
                targetHost,
                targetPort,
                username,
                upstreamUuid,
                groupTags,
                badgeId,
                subnetHash,
                signature
        );
        return new DecodedFrame(ticket, signedBody);
    }

    public static boolean verifySignature(DecodedFrame frame, PublicKey publicKey) {
        if (frame == null || publicKey == null) {
            return false;
        }
        byte[] signedBody = frame.signedBody();
        byte[] signature = frame.ticket().signature();
        return Ed25519KeySupport.verify(publicKey, prependDst(signedBody), signature);
    }

    private static byte[] encodeBody(
            int flags,
            byte[] kid,
            byte[] nonce,
            long issuedAtSec,
            long expiresAtSec,
            String sourceId,
            String targetAud,
            String targetHost,
            int targetPort,
            String username,
            UUID upstreamUuid,
            List<String> groupTags,
            String badgeId,
            byte[] subnetHash
    ) {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(256);
            DataOutputStream out = new DataOutputStream(baos);

            out.writeByte(VisaTicket.MAGIC_VERSION_V1);
            out.writeByte(flags & 0xFF);
            out.write(kid);
            out.write(nonce);
            out.writeLong(issuedAtSec);
            out.writeLong(expiresAtSec);

            writePrefixedBytes(out, sourceId.getBytes(StandardCharsets.UTF_8));
            writePrefixedBytes(out, targetAud.getBytes(StandardCharsets.UTF_8));
            writePrefixedBytes(out, targetHost.getBytes(StandardCharsets.US_ASCII));
            out.writeShort(targetPort);
            writePrefixedBytes(out, username.getBytes(StandardCharsets.UTF_8));
            out.writeLong(upstreamUuid.getMostSignificantBits());
            out.writeLong(upstreamUuid.getLeastSignificantBits());

            out.writeByte(groupTags.size());
            for (String tag : groupTags) {
                writePrefixedBytes(out, tag.getBytes(StandardCharsets.UTF_8));
            }

            writePrefixedBytes(out, badgeId.getBytes(StandardCharsets.UTF_8));
            out.write(subnetHash);
            out.flush();
            return baos.toByteArray();
        } catch (IOException ex) {
            throw new IllegalStateException("Unexpected IOException while encoding ticket body", ex);
        }
    }

    private static void writePrefixedBytes(DataOutputStream out, byte[] bytes) throws IOException {
        if (bytes.length > 255) {
            throw new IllegalArgumentException("Field byte length exceeds uint8 limit: " + bytes.length);
        }
        out.writeByte(bytes.length);
        out.write(bytes);
    }

    private static byte[] prependDst(byte[] bodyBytes) {
        byte[] result = new byte[DST.length + bodyBytes.length];
        System.arraycopy(DST, 0, result, 0, DST.length);
        System.arraycopy(bodyBytes, 0, result, DST.length, bodyBytes.length);
        return result;
    }

    private static boolean isValidNormalizedAsciiHost(String host) {
        if (host == null || host.isEmpty() || host.length() > MAX_HOST_BYTES) {
            return false;
        }
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                return false;
            }
        }
        return host.equals(IdentityIsolator.normalizeVirtualHost(host));
    }

    private static int readUnsignedByte(ByteBuffer buf, String field) {
        if (buf.remaining() < 1) {
            throw new IllegalArgumentException("Truncated ticket frame reading " + field);
        }
        return Byte.toUnsignedInt(buf.get());
    }

    private static int readUnsignedShort(ByteBuffer buf, String field) {
        if (buf.remaining() < 2) {
            throw new IllegalArgumentException("Truncated ticket frame reading " + field);
        }
        return Short.toUnsignedInt(buf.getShort());
    }

    private static long readLong(ByteBuffer buf, String field) {
        if (buf.remaining() < 8) {
            throw new IllegalArgumentException("Truncated ticket frame reading " + field);
        }
        return buf.getLong();
    }

    private static byte[] readFixedBytes(ByteBuffer buf, int length, String field) {
        if (buf.remaining() < length) {
            throw new IllegalArgumentException("Truncated ticket frame reading " + field);
        }
        byte[] bytes = new byte[length];
        buf.get(bytes);
        return bytes;
    }

    private static String readUtf8Field(ByteBuffer buf, int minBytes, int maxBytes, String field) {
        int len = readUnsignedByte(buf, field + ".len");
        if (len < minBytes || len > maxBytes) {
            throw new IllegalArgumentException(
                    "Field " + field + " length " + len + " outside [" + minBytes + ", " + maxBytes + "]"
            );
        }
        byte[] raw = readFixedBytes(buf, len, field);
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            CharBuffer decoded = decoder.decode(ByteBuffer.wrap(raw));
            return decoded.toString();
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("Malformed UTF-8 in field " + field, ex);
        }
    }

    private static String readAsciiField(ByteBuffer buf, int minBytes, int maxBytes, String field) {
        int len = readUnsignedByte(buf, field + ".len");
        if (len < minBytes || len > maxBytes) {
            throw new IllegalArgumentException(
                    "Field " + field + " length " + len + " outside [" + minBytes + ", " + maxBytes + "]"
            );
        }
        byte[] raw = readFixedBytes(buf, len, field);
        for (byte b : raw) {
            int unsigned = Byte.toUnsignedInt(b);
            if (unsigned < 0x21 || unsigned > 0x7E) {
                throw new IllegalArgumentException("Non-printable ASCII byte in field " + field);
            }
        }
        return new String(raw, StandardCharsets.US_ASCII);
    }
}
