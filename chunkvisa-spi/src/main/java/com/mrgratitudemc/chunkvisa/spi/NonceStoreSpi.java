package com.mrgratitudemc.chunkvisa.spi;

/**
 * MIT Service Provider Interface for atomic one-time ticket nonce consumption.
 *
 * <p>Core provides a strict TTL-bounded in-memory implementation that NEVER evicts
 * unexpired nonces and fails closed at capacity. Future federation extensions can plug in
 * distributed atomic stores (e.g. Redis SET NX PX) via this SPI without modifying core.
 */
public interface NonceStoreSpi {

    enum ConsumeResult {
        /** Nonce was atomically recorded for the first time. */
        CONSUMED,
        /** Nonce was already consumed within its active TTL window (replay detected). */
        REPLAY,
        /** Store reached hard memory ceiling or backend unavailable (fail-closed reject). */
        CAPACITY_EXHAUSTED_FAIL_CLOSED
    }

    /**
     * Atomically records {@code nonceKey} until {@code expiresAtEpochMs}.
     *
     * @param issuerId         logical issuer identifier
     * @param nonceHex         32-char lowercase hex encoding of the 16-byte nonce
     * @param expiresAtEpochMs epoch millis when this nonce may safely expire
     * @param nowEpochMs       current epoch millis
     * @return atomic outcome
     */
    ConsumeResult consumeOnce(String issuerId, String nonceHex, long expiresAtEpochMs, long nowEpochMs);

    /**
     * Returns current number of active unexpired nonce entries tracked by this store.
     */
    int activeEntryCount();
}
