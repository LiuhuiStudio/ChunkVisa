package com.mrgratitudemc.chunkvisa.spi;

import java.util.Locale;

/**
 * Optional client network fingerprint binding policy for transfer tickets.
 */
public enum IpBindingMode {
    NONE,
    SUBNET_V4_24_V6_64,
    STRICT_IP;

    public static IpBindingMode parse(String raw, IpBindingMode fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return IpBindingMode.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            return fallback;
        }
    }
}
