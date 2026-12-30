package com.mrgratitudemc.chunkvisa.spi;

import java.util.Collection;
import java.util.Optional;

/**
 * MIT Service Provider Interface for resolving trusted issuer keys and policies.
 *
 * <p>Core provides static YAML configuration lookup. Future federation modules can provide
 * dynamic signed JWKS / CRL rotation behind this interface.
 */
public interface KeyDirectorySpi {

    /**
     * Finds a trusted issuer matching the 8-byte key fingerprint {@code kid}.
     */
    Optional<IssuerTrustSpec> findByKid(byte[] kid);

    /**
     * Finds a trusted issuer by its logical {@code issuerId}.
     */
    Optional<IssuerTrustSpec> findByIssuerId(String issuerId);

    /**
     * Returns all currently active trusted issuers.
     */
    Collection<IssuerTrustSpec> allIssuers();

    /**
     * Checks whether a given {@code kid} or {@code issuerId} has been revoked.
     */
    default boolean isRevoked(String issuerId, byte[] kid) {
        return false;
    }
}
