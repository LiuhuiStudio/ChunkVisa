package com.mrgratitudemc.chunkvisa.spi;

import java.util.Locale;

/**
 * Trust tier assigned by a verifier to a federated partner issuer.
 */
public enum TrustTier {
    SELF,
    ALLY,
    GUEST;

    public static TrustTier parse(String raw, TrustTier fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return TrustTier.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            return fallback;
        }
    }
}
