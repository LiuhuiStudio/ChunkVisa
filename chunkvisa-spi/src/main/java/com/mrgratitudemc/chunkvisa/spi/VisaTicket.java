package com.mrgratitudemc.chunkvisa.spi;

import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Immutable parsed representation of a ChunkVisa Binary Wire Ticket V1.
 */
public final class VisaTicket {

    public static final int MAGIC_VERSION_V1 = 0x01;
    public static final int FLAG_UPSTREAM_VERIFIED = 0x01;
    public static final int FLAG_SUBNET_BOUND = 0x02;
    public static final int FLAG_ALLOW_RETURN = 0x04;

    private final int version;
    private final int flags;
    private final byte[] kid;
    private final byte[] nonce;
    private final long issuedAtSec;
    private final long expiresAtSec;
    private final String sourceId;
    private final String targetAud;
    private final String targetHost;
    private final int targetPort;
    private final String username;
    private final UUID upstreamUuid;
    private final List<String> groupTags;
    private final String badgeId;
    private final byte[] subnetHash;
    private final byte[] signature;

    public VisaTicket(
            int version,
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
            byte[] subnetHash,
            byte[] signature
    ) {
        this.version = version;
        this.flags = flags;
        this.kid = kid == null ? new byte[0] : Arrays.copyOf(kid, kid.length);
        this.nonce = nonce == null ? new byte[0] : Arrays.copyOf(nonce, nonce.length);
        this.issuedAtSec = issuedAtSec;
        this.expiresAtSec = expiresAtSec;
        this.sourceId = Objects.requireNonNullElse(sourceId, "");
        this.targetAud = Objects.requireNonNullElse(targetAud, "");
        this.targetHost = Objects.requireNonNullElse(targetHost, "");
        this.targetPort = targetPort;
        this.username = Objects.requireNonNullElse(username, "");
        this.upstreamUuid = Objects.requireNonNull(upstreamUuid, "upstreamUuid");
        this.groupTags = groupTags == null ? List.of() : List.copyOf(groupTags);
        this.badgeId = Objects.requireNonNullElse(badgeId, "");
        this.subnetHash = subnetHash == null ? new byte[8] : Arrays.copyOf(subnetHash, subnetHash.length);
        this.signature = signature == null ? new byte[0] : Arrays.copyOf(signature, signature.length);
    }

    public int version() {
        return version;
    }

    public int flags() {
        return flags;
    }

    public boolean isUpstreamVerified() {
        return (flags & FLAG_UPSTREAM_VERIFIED) != 0;
    }

    public boolean isSubnetBound() {
        return (flags & FLAG_SUBNET_BOUND) != 0;
    }

    public boolean isReturnRequested() {
        return (flags & FLAG_ALLOW_RETURN) != 0;
    }

    public byte[] kid() {
        return Arrays.copyOf(kid, kid.length);
    }

    public byte[] nonce() {
        return Arrays.copyOf(nonce, nonce.length);
    }

    public long issuedAtSec() {
        return issuedAtSec;
    }

    public long expiresAtSec() {
        return expiresAtSec;
    }

    public String sourceId() {
        return sourceId;
    }

    public String targetAud() {
        return targetAud;
    }

    public String targetHost() {
        return targetHost;
    }

    public int targetPort() {
        return targetPort;
    }

    public String username() {
        return username;
    }

    public UUID upstreamUuid() {
        return upstreamUuid;
    }

    public List<String> groupTags() {
        return groupTags;
    }

    public String badgeId() {
        return badgeId;
    }

    public byte[] subnetHash() {
        return Arrays.copyOf(subnetHash, subnetHash.length);
    }

    public byte[] signature() {
        return Arrays.copyOf(signature, signature.length);
    }
}
