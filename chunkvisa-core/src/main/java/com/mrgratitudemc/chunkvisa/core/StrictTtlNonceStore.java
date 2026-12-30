package com.mrgratitudemc.chunkvisa.core;

import com.mrgratitudemc.chunkvisa.spi.NonceStoreSpi;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Thread-safe, strict TTL-bounded one-time nonce store.
 *
 * <p>Unexpired nonces are NEVER evicted. When the hard entry ceiling is reached and no
 * expired entries can be reclaimed, new insertions fail closed with
 * {@link ConsumeResult#CAPACITY_EXHAUSTED_FAIL_CLOSED}.
 */
public final class StrictTtlNonceStore implements NonceStoreSpi {

    public static final int DEFAULT_MAX_ENTRIES = 200_000;

    private final int maxEntries;
    private final ConcurrentHashMap<String, Long> nonces = new ConcurrentHashMap<>();
    private final AtomicInteger activeCount = new AtomicInteger(0);

    public StrictTtlNonceStore() {
        this(DEFAULT_MAX_ENTRIES);
    }

    public StrictTtlNonceStore(int maxEntries) {
        if (maxEntries <= 0) {
            throw new IllegalArgumentException("maxEntries must be positive: " + maxEntries);
        }
        this.maxEntries = maxEntries;
    }

    @Override
    public ConsumeResult consumeOnce(String issuerId, String nonceHex, long expiresAtEpochMs, long nowEpochMs) {
        if (issuerId == null || issuerId.isBlank()) {
            throw new IllegalArgumentException("issuerId must not be null or blank");
        }
        if (nonceHex == null || nonceHex.isBlank()) {
            throw new IllegalArgumentException("nonceHex must not be null or blank");
        }
        if (expiresAtEpochMs <= nowEpochMs) {
            throw new IllegalArgumentException("expiresAtEpochMs must be strictly greater than nowEpochMs");
        }

        String compositeKey = issuerId + ":" + nonceHex;

        Long existingFast = nonces.get(compositeKey);
        if (existingFast != null && existingFast > nowEpochMs) {
            return ConsumeResult.REPLAY;
        }

        if (activeCount.get() >= maxEntries) {
            purgeExpired(nowEpochMs);
        }

        ConsumeResult firstAttempt = tryConsumeAtomic(compositeKey, expiresAtEpochMs, nowEpochMs);
        if (firstAttempt != ConsumeResult.CAPACITY_EXHAUSTED_FAIL_CLOSED) {
            return firstAttempt;
        }

        purgeExpired(nowEpochMs);
        if (activeCount.get() < maxEntries) {
            return tryConsumeAtomic(compositeKey, expiresAtEpochMs, nowEpochMs);
        }
        return ConsumeResult.CAPACITY_EXHAUSTED_FAIL_CLOSED;
    }

    @Override
    public int activeEntryCount() {
        return activeCount.get();
    }

    public int purgeExpired(long nowEpochMs) {
        int removed = 0;
        for (Map.Entry<String, Long> entry : nonces.entrySet()) {
            Long exp = entry.getValue();
            if (exp != null && exp <= nowEpochMs) {
                boolean[] didRemove = new boolean[1];
                nonces.computeIfPresent(entry.getKey(), (k, currentExp) -> {
                    if (currentExp <= nowEpochMs) {
                        didRemove[0] = true;
                        activeCount.decrementAndGet();
                        return null;
                    }
                    return currentExp;
                });
                if (didRemove[0]) {
                    removed++;
                }
            }
        }
        return removed;
    }

    private ConsumeResult tryConsumeAtomic(String compositeKey, long expiresAtEpochMs, long nowEpochMs) {
        ConsumeResult[] outcome = new ConsumeResult[1];
        nonces.compute(compositeKey, (k, existingExp) -> {
            if (existingExp != null && existingExp > nowEpochMs) {
                outcome[0] = ConsumeResult.REPLAY;
                return existingExp;
            }
            if (existingExp != null) {
                // Existing entry is expired and replaced in place; map cardinality is unchanged.
                outcome[0] = ConsumeResult.CONSUMED;
                return expiresAtEpochMs;
            }
            if (!tryReserveCapacity()) {
                outcome[0] = ConsumeResult.CAPACITY_EXHAUSTED_FAIL_CLOSED;
                return null;
            }
            outcome[0] = ConsumeResult.CONSUMED;
            return expiresAtEpochMs;
        });
        return outcome[0];
    }

    private boolean tryReserveCapacity() {
        while (true) {
            int current = activeCount.get();
            if (current >= maxEntries) {
                return false;
            }
            if (activeCount.compareAndSet(current, current + 1)) {
                return true;
            }
        }
    }
}
