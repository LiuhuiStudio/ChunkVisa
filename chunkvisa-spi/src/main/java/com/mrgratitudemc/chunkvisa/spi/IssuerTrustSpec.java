package com.mrgratitudemc.chunkvisa.spi;

import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * Verifier-side trust, quota, and gate policy for a single federated issuer.
 */
public final class IssuerTrustSpec {

    private final String issuerId;
    private final PublicKey publicKey;
    private final byte[] kid;
    private final byte[] publicKeyEncoded;
    private final TrustTier trustTier;
    private final SessionPolicy sessionPolicy;
    private final boolean operatorEulaComplianceConfirmed;
    private final IpBindingMode ipBindingMode;
    private final int maxConcurrentVisitors;
    private final boolean allowReturn;
    private final boolean allowRetransfer;
    private final String returnEndpoint;
    private final String returnTargetAud;
    private final List<String> allowedSourceGroups;
    private final String openWindowSpec;
    private final String targetBackendServer;
    private final String badgeDisplayTemplate;

    public IssuerTrustSpec(
            String issuerId,
            PublicKey publicKey,
            byte[] kid,
            byte[] publicKeyEncoded,
            TrustTier trustTier,
            SessionPolicy sessionPolicy,
            boolean operatorEulaComplianceConfirmed,
            IpBindingMode ipBindingMode,
            int maxConcurrentVisitors,
            boolean allowReturn,
            boolean allowRetransfer,
            String returnEndpoint,
            String returnTargetAud,
            List<String> allowedSourceGroups,
            String openWindowSpec,
            String targetBackendServer,
            String badgeDisplayTemplate
    ) {
        this.issuerId = Objects.requireNonNull(issuerId, "issuerId");
        this.publicKey = Objects.requireNonNull(publicKey, "publicKey");
        this.kid = Arrays.copyOf(Objects.requireNonNull(kid, "kid"), kid.length);
        this.publicKeyEncoded = Arrays.copyOf(Objects.requireNonNull(publicKeyEncoded, "publicKeyEncoded"), publicKeyEncoded.length);
        this.trustTier = trustTier == null ? TrustTier.GUEST : trustTier;
        this.sessionPolicy = sessionPolicy == null ? SessionPolicy.MOJANG_STRICT : sessionPolicy;
        this.operatorEulaComplianceConfirmed = operatorEulaComplianceConfirmed;
        this.ipBindingMode = ipBindingMode == null ? IpBindingMode.NONE : ipBindingMode;
        this.maxConcurrentVisitors = maxConcurrentVisitors;
        this.allowReturn = allowReturn;
        this.allowRetransfer = allowRetransfer;
        this.returnEndpoint = returnEndpoint == null ? "" : returnEndpoint.trim();
        this.returnTargetAud = returnTargetAud == null ? "" : returnTargetAud.trim();
        this.allowedSourceGroups = sanitizeAllowedGroups(allowedSourceGroups);
        this.openWindowSpec = openWindowSpec == null ? "" : openWindowSpec.trim();
        this.targetBackendServer = targetBackendServer == null ? "" : targetBackendServer.trim();
        this.badgeDisplayTemplate = badgeDisplayTemplate == null ? "" : badgeDisplayTemplate;
    }

    public String issuerId() {
        return issuerId;
    }

    public PublicKey publicKey() {
        return publicKey;
    }

    public byte[] kid() {
        return Arrays.copyOf(kid, kid.length);
    }

    public byte[] publicKeyEncoded() {
        return Arrays.copyOf(publicKeyEncoded, publicKeyEncoded.length);
    }

    public TrustTier trustTier() {
        return trustTier;
    }

    public SessionPolicy sessionPolicy() {
        return sessionPolicy;
    }

    public boolean operatorEulaComplianceConfirmed() {
        return operatorEulaComplianceConfirmed;
    }

    /**
     * Enforces the double-lock compliance gate: delegated session mode is active ONLY when
     * BOTH FEDERATED_DELEGATED and explicit operator compliance confirmation are configured.
     */
    public boolean isDelegatedSessionActive() {
        return sessionPolicy == SessionPolicy.FEDERATED_DELEGATED && operatorEulaComplianceConfirmed;
    }

    public IpBindingMode ipBindingMode() {
        return ipBindingMode;
    }

    public int maxConcurrentVisitors() {
        return maxConcurrentVisitors;
    }

    public boolean allowReturn() {
        return allowReturn;
    }

    public boolean allowRetransfer() {
        return allowRetransfer;
    }

    public String returnEndpoint() {
        return returnEndpoint;
    }

    public String returnTargetAud() {
        return returnTargetAud;
    }

    public List<String> allowedSourceGroups() {
        return allowedSourceGroups;
    }

    public String openWindowSpec() {
        return openWindowSpec;
    }

    public String targetBackendServer() {
        return targetBackendServer;
    }

    public String badgeDisplayTemplate() {
        return badgeDisplayTemplate;
    }

    private static List<String> sanitizeAllowedGroups(List<String> groups) {
        if (groups == null || groups.isEmpty()) {
            return List.of();
        }
        List<String> cleaned = new ArrayList<>(groups.size());
        for (String group : groups) {
            if (group != null && !group.isBlank()) {
                cleaned.add(group.trim());
            }
        }
        return cleaned.isEmpty() ? List.of() : List.copyOf(cleaned);
    }
}
