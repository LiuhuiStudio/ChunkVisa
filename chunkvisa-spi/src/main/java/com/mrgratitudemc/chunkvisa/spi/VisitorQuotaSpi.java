package com.mrgratitudemc.chunkvisa.spi;

/**
 * Atomic concurrency quota tracker for active federated visitors per issuer.
 */
public interface VisitorQuotaSpi {

    boolean tryAcquireSlot(String issuerId, int maxConcurrent);

    void releaseSlot(String issuerId);
}
