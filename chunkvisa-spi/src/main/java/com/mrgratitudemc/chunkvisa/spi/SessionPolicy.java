package com.mrgratitudemc.chunkvisa.spi;

import java.util.Locale;

/**
 * Upstream session verification policy for signed transfer arrivals.
 */
public enum SessionPolicy {
    /**
     * Default strict mode: preserves full Mojang online-mode session authentication
     * while verifying transfer origin, trust tier, and federated context metadata.
     */
    MOJANG_STRICT,

    /**
     * Advanced self-hosted federation mode: trusts the upstream issuer's Ed25519
     * attestation for delegated session handoff. Requires explicit operator compliance
     * confirmation in configuration before activation.
     */
    FEDERATED_DELEGATED;

    public static SessionPolicy parse(String raw, SessionPolicy fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return SessionPolicy.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            return fallback;
        }
    }
}
