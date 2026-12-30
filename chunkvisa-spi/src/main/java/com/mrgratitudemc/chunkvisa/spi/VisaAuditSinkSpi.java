package com.mrgratitudemc.chunkvisa.spi;

/**
 * MIT Service Provider Interface for structured federation security and transfer audit events.
 */
public interface VisaAuditSinkSpi {

    enum EventOutcome {
        ISSUED,
        VERIFIED_MOJANG_STRICT,
        VERIFIED_FEDERATED_DELEGATED,
        DENIED_INVALID_FRAME,
        DENIED_UNKNOWN_ISSUER,
        DENIED_INVALID_SIGNATURE,
        DENIED_EXPIRED,
        DENIED_AUDIENCE_MISMATCH,
        DENIED_VIRTUAL_HOST_MISMATCH,
        DENIED_USERNAME_MISMATCH,
        DENIED_SUBNET_MISMATCH,
        DENIED_REPLAY,
        DENIED_CAPACITY_FAIL_CLOSED,
        DENIED_POLICY_GATE,
        DENIED_COLLISION_GUARD,
        DENIED_COMPLIANCE_UNCONFIRMED,
        RETURN_ISSUED,
        DEPARTURE_DENIED
    }

    void record(EventOutcome outcome, String issuerId, String username, String remoteIp, String detail);

    static VisaAuditSinkSpi noop() {
        return (outcome, issuerId, username, remoteIp, detail) -> {
        };
    }
}
