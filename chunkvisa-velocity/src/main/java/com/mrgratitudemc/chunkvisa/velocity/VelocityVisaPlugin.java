package com.mrgratitudemc.chunkvisa.velocity;

import com.google.inject.Inject;
import com.mrgratitudemc.chunkvisa.core.CookieKeyDeriver;
import com.mrgratitudemc.chunkvisa.core.FederationPolicyEngine;
import com.mrgratitudemc.chunkvisa.core.I18nBundle;
import com.mrgratitudemc.chunkvisa.core.IdentityIsolator;
import com.mrgratitudemc.chunkvisa.core.PremiumRegistryStore;
import com.mrgratitudemc.chunkvisa.core.StrictTtlNonceStore;
import com.mrgratitudemc.chunkvisa.core.TicketWireCodec;
import com.mrgratitudemc.chunkvisa.spi.IssuerTrustSpec;
import com.mrgratitudemc.chunkvisa.spi.SessionPolicy;
import com.mrgratitudemc.chunkvisa.spi.VisaAuditSinkSpi;
import com.mrgratitudemc.chunkvisa.spi.VisaAuditSinkSpi.EventOutcome;
import com.mrgratitudemc.chunkvisa.spi.VisaTicket;
import com.mrgratitudemc.chunkvisa.spi.VisitorQuotaSpi;
import com.velocitypowered.api.command.CommandMeta;
import com.velocitypowered.api.event.EventTask;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.command.CommandExecuteEvent;
import com.velocitypowered.api.event.connection.DisconnectEvent;
import com.velocitypowered.api.event.connection.PostLoginEvent;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.event.connection.PreLoginEvent.PreLoginComponentResult;
import com.velocitypowered.api.event.player.CookieReceiveEvent;
import com.velocitypowered.api.event.player.GameProfileRequestEvent;
import com.velocitypowered.api.event.player.ServerPreConnectEvent;
import com.velocitypowered.api.event.player.configuration.PlayerEnteredConfigurationEvent;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.network.HandshakeIntent;
import com.velocitypowered.api.plugin.Plugin;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.InboundConnection;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import com.velocitypowered.api.util.GameProfile;
import io.netty.channel.Channel;
import net.kyori.adventure.key.Key;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import org.slf4j.Logger;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;

/**
 * ChunkVisa Velocity Verifier plugin entrypoint.
 *
 * <p>Performs zero-trust, single-RTT Netty LOGIN cookie verification for incoming
 * {@link HandshakeIntent#TRANSFER} connections (protocol >= 766), enforcing strict
 * Ed25519 signature, audience, virtual-host, username, replay, quota, and identity
 * collision gates without importing any {@code com.velocitypowered.proxy.*} classes.
 */
@Plugin(
        id = "chunkvisa",
        name = "ChunkVisa",
        version = "1.0.0",
        description = "Zero-Trust Cross-Proxy Signed Transfer and Server Federation",
        authors = {"MrGratitudeMC"}
)
public final class VelocityVisaPlugin {

    private static final int MIN_TRANSFER_COOKIE_PROTOCOL = 766;
    private static final long PENDING_CONTEXT_TTL_MS = 60_000L;
    private static final int MAX_AUDIT_DETAIL_CHARS = 256;

    private final ProxyServer server;
    private final Logger logger;
    private final Path dataDirectory;
    private final VisaAuditSinkSpi auditSink;
    private final Object keyReloadLock = new Object();

    private final ConcurrentHashMap<String, AtomicInteger> pendingPerIp = new ConcurrentHashMap<>();
    private final Map<InboundConnection, VerifiedArrivalContext> pendingArrivals =
            Collections.synchronizedMap(new IdentityHashMap<>());
    private final ConcurrentHashMap<UUID, VerifiedArrivalContext> postProfileArrivals = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<UUID, VerifiedVisaSession> activeVisitorSessions = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, AtomicInteger> activeVisitorsByIssuer = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, AtomicInteger> activeAndInFlightByIssuer = new ConcurrentHashMap<>();

    private final VisitorQuotaSpi visitorQuotaSpi = new VisitorQuotaSpi() {
        @Override
        public boolean tryAcquireSlot(String issuerId, int maxConcurrent) {
            if (issuerId == null || issuerId.isBlank()) {
                return false;
            }
            if (maxConcurrent <= 0) {
                return true;
            }
            boolean[] acquired = new boolean[1];
            activeAndInFlightByIssuer.compute(issuerId, (k, counter) -> {
                if (counter == null) {
                    acquired[0] = true;
                    return new AtomicInteger(1);
                }
                int current = counter.get();
                if (current >= maxConcurrent) {
                    acquired[0] = false;
                    return counter;
                }
                counter.set(current + 1);
                acquired[0] = true;
                return counter;
            });
            return acquired[0];
        }

        @Override
        public void releaseSlot(String issuerId) {
            if (issuerId == null || issuerId.isBlank()) {
                return;
            }
            activeAndInFlightByIssuer.computeIfPresent(issuerId, (k, counter) -> {
                int remaining = Math.max(0, counter.get() - 1);
                if (remaining == 0) {
                    return null;
                }
                counter.set(remaining);
                return counter;
            });
        }
    };

    private record RuntimeSnapshot(
            VelocityVisaConfig config,
            I18nBundle i18n,
            StrictTtlNonceStore nonceStore,
            FederationPolicyEngine policyEngine
    ) {
    }

    private volatile RuntimeSnapshot runtime;
    private volatile Optional<Boolean> acceptsTransfersStatus = Optional.empty();
    private PremiumRegistryStore premiumRegistry;

    public record VerifiedArrivalContext(
            InboundConnection connection,
            VisaTicket ticket,
            IssuerTrustSpec issuer,
            String matchedCookieKey,
            UUID isolatedUuid,
            String isolatedName,
            boolean forceOfflineDelegated,
            long createdAtMs,
            Runnable releaseLeaseOnce
    ) {
    }

    public static final class VerifiedVisaSession {
        private final Player player;
        private final UUID playerUuid;
        private final String playerUsername;
        private final VisaTicket ticket;
        private final IssuerTrustSpec issuer;
        private final String matchedCookieKey;
        private final boolean forceOfflineDelegated;
        private final long joinedAtMs;
        private final Runnable releaseLeaseOnce;
        private final AtomicBoolean cookieWiped = new AtomicBoolean(false);
        private final AtomicLong lastReturnEpochMs = new AtomicLong(0L);

        public VerifiedVisaSession(
                Player player,
                UUID playerUuid,
                String playerUsername,
                VisaTicket ticket,
                IssuerTrustSpec issuer,
                String matchedCookieKey,
                boolean forceOfflineDelegated,
                long joinedAtMs,
                Runnable releaseLeaseOnce
        ) {
            this.player = player;
            this.playerUuid = playerUuid;
            this.playerUsername = playerUsername;
            this.ticket = ticket;
            this.issuer = issuer;
            this.matchedCookieKey = matchedCookieKey;
            this.forceOfflineDelegated = forceOfflineDelegated;
            this.joinedAtMs = joinedAtMs;
            this.releaseLeaseOnce = releaseLeaseOnce;
        }

        public Player player() {
            return player;
        }

        public UUID playerUuid() {
            return playerUuid;
        }

        public String playerUsername() {
            return playerUsername;
        }

        public VisaTicket ticket() {
            return ticket;
        }

        public IssuerTrustSpec issuer() {
            return issuer;
        }

        public String matchedCookieKey() {
            return matchedCookieKey;
        }

        public boolean forceOfflineDelegated() {
            return forceOfflineDelegated;
        }

        public long joinedAtMs() {
            return joinedAtMs;
        }

        public Runnable releaseLeaseOnce() {
            return releaseLeaseOnce;
        }

        public boolean markCookieWipedOnce() {
            return cookieWiped.compareAndSet(false, true);
        }

        public boolean tryAcquireReturnCooldown(long nowMs, long cooldownMs) {
            while (true) {
                long prev = lastReturnEpochMs.get();
                if (prev > 0L && nowMs >= prev && (nowMs - prev) < cooldownMs) {
                    return false;
                }
                if (lastReturnEpochMs.compareAndSet(prev, nowMs)) {
                    return true;
                }
            }
        }
    }

    @Inject
    public VelocityVisaPlugin(ProxyServer server, Logger logger, @DataDirectory Path dataDirectory) {
        this.server = server;
        this.logger = logger;
        this.dataDirectory = dataDirectory;
        this.auditSink = this::recordAuditEvent;
    }

    @Subscribe
    public void onProxyInitialize(ProxyInitializeEvent event) {
        this.premiumRegistry = new PremiumRegistryStore(dataDirectory, createJulBridgeLogger(logger));
        this.premiumRegistry.init();

        try {
            I18nBundle.extractBundledLanguages(dataDirectory, getClass().getClassLoader());
        } catch (IOException ex) {
            logger.warn("Could not extract default lang/*.yml files into {}: {}", dataDirectory, ex.getMessage());
        }

        try {
            reloadConfiguration(true);
        } catch (IOException ex) {
            logger.error("Failed to initialize ChunkVisa configuration", ex);
            return;
        }

        this.acceptsTransfersStatus = NettyChannelExtractor.probeAcceptsTransfers(server.getConfiguration());
        if (acceptsTransfersStatus.isPresent() && !acceptsTransfersStatus.get()) {
            logger.warn("==========================================================================");
            logger.warn("ChunkVisa Warning: Velocity 'accepts-transfers' is currently FALSE!");
            logger.warn("Incoming transfer packets from federated hubs will be rejected by Velocity.");
            logger.warn("Enable 'accepts-transfers = true' in velocity.toml to allow transfers.");
            logger.warn("==========================================================================");
        } else if (acceptsTransfersStatus.isEmpty()) {
            logger.info("Unable to reflectively read 'accepts-transfers' from ProxyConfig; verify velocity.toml manually.");
        }

        CommandMeta commandMeta = server.getCommandManager()
                .metaBuilder("chunkvisa")
                .aliases("cvisa")
                .plugin(this)
                .build();
        server.getCommandManager().register(commandMeta, new VelocityVisaCommand(this));

        RuntimeSnapshot snap = this.runtime;
        logger.info(
                "ChunkVisa Velocity Verifier v1.0.0 ready (server-id={}, locale={}, issuers={})",
                snap.config().serverId(),
                snap.i18n().activeLocale(),
                snap.config().allIssuers().size()
        );
    }

    @Subscribe
    public void onProxyShutdown(ProxyShutdownEvent event) {
        if (premiumRegistry != null) {
            premiumRegistry.close();
        }
        pendingArrivals.clear();
        postProfileArrivals.clear();
        activeVisitorSessions.clear();
        activeVisitorsByIssuer.clear();
        activeAndInFlightByIssuer.clear();
        pendingPerIp.clear();
    }

    public void reloadConfiguration(boolean initialLoad) throws IOException {
        synchronized (keyReloadLock) {
            VelocityVisaConfig loaded = VelocityVisaConfig.load(dataDirectory, logger);
            I18nBundle loadedI18n = new I18nBundle(dataDirectory, loaded.locale(), getClass().getClassLoader());
            loadedI18n.load();

            RuntimeSnapshot prev = this.runtime;
            StrictTtlNonceStore store;
            if (prev == null || initialLoad) {
                store = new StrictTtlNonceStore(loaded.maxNonceEntries());
            } else {
                store = prev.nonceStore();
                if (prev.config().maxNonceEntries() != loaded.maxNonceEntries()) {
                    logger.info(
                            "max-nonce-entries changed ({} -> {}); keeping existing nonce store until proxy restart.",
                            prev.config().maxNonceEntries(),
                            loaded.maxNonceEntries()
                    );
                }
            }

            FederationPolicyEngine engine = new FederationPolicyEngine(
                    loaded,
                    store,
                    auditSink,
                    loaded.clockSkewSeconds()
            );

            this.runtime = new RuntimeSnapshot(loaded, loadedI18n, store, engine);

            for (IssuerTrustSpec issuer : loaded.allIssuers()) {
                if (issuer.sessionPolicy() == SessionPolicy.FEDERATED_DELEGATED
                        && !issuer.operatorEulaComplianceConfirmed()) {
                    logger.warn(
                            "Issuer '{}' requested FEDERATED_DELEGATED without operator-eula-compliance-confirmed: true. "
                                    + "Delegated arrivals from this issuer will be denied until confirmed.",
                            issuer.issuerId()
                    );
                }
            }
        }
    }

    @Subscribe(priority = Short.MAX_VALUE)
    public EventTask onPreLogin(PreLoginEvent event) {
        if (!event.getResult().isAllowed()) {
            return null;
        }
        RuntimeSnapshot snap = this.runtime;
        if (snap == null) {
            return null;
        }
        VelocityVisaConfig cfg = snap.config();
        FederationPolicyEngine engine = snap.policyEngine();
        InboundConnection inbound = event.getConnection();

        // 0ms fast-path bypass for standard logins, status pings, legacy protocols, or unconfigured verifiers
        if (inbound.getHandshakeIntent() != HandshakeIntent.TRANSFER
                || inbound.getProtocolVersion().getProtocol() < MIN_TRANSFER_COOKIE_PROTOCOL
                || cfg == null
                || engine == null
                || cfg.allIssuers().isEmpty()) {
            return null;
        }

        purgeStalePendingContexts(System.currentTimeMillis());

        InetSocketAddress remoteSocket = inbound.getRemoteAddress();
        InetAddress remoteAddress = remoteSocket != null ? remoteSocket.getAddress() : null;
        String ipKey = remoteAddress != null ? remoteAddress.getHostAddress() : "unknown";
        String username = event.getUsername();

        if (!tryAcquirePendingSlot(ipKey, cfg.maxPendingPerIp())) {
            auditSink.record(EventOutcome.DENIED_POLICY_GATE, "", username, ipKey, "per-ip pending limit exceeded");
            event.setResult(PreLoginComponentResult.denied(denyComponent("deny.policy_gate")));
            return null;
        }

        Optional<Channel> channelOpt = NettyChannelExtractor.extractChannel(inbound);
        if (channelOpt.isEmpty()
                || !channelOpt.get().isActive()
                || !CookieLoginFrameHandler.isPipelineReadyForInjection(channelOpt.get().pipeline())) {
            auditSink.record(
                    EventOutcome.DENIED_INVALID_FRAME,
                    "",
                    username,
                    ipKey,
                    "unable to attach login cookie handler on channel pipeline"
            );
            releasePendingSlot(ipKey);
            if (cfg.requireTicketForAllTransfers() || !cfg.allowUnsignedTransfersAsOnline()) {
                event.setResult(PreLoginComponentResult.denied(denyComponent("deny.invalid_frame")));
            }
            return null;
        }

        Channel channel = channelOpt.get();
        Map<String, String> cookieKeyToIssuerId = new LinkedHashMap<>();
        List<String> cookieKeys = new ArrayList<>();
        for (IssuerTrustSpec issuer : cfg.allIssuers()) {
            String fullKey = CookieKeyDeriver.deriveFullKey(issuer.publicKeyEncoded(), cfg.serverId());
            if (!cookieKeyToIssuerId.containsKey(fullKey)
                    && cookieKeys.size() < CookieLoginFrameHandler.MAX_COOKIE_KEYS) {
                cookieKeyToIssuerId.put(fullKey, issuer.issuerId());
                cookieKeys.add(fullKey);
            }
        }
        if (cookieKeys.isEmpty()) {
            releasePendingSlot(ipKey);
            return null;
        }

        return EventTask.withContinuation(continuation -> {
            AtomicBoolean resumed = new AtomicBoolean(false);
            Runnable finishOnce = () -> {
                if (resumed.compareAndSet(false, true)) {
                    releasePendingSlot(ipKey);
                    continuation.resume();
                }
            };

            try {
                channel.eventLoop().execute(() -> {
                    if (!channel.isActive() || !CookieLoginFrameHandler.isPipelineReadyForInjection(channel.pipeline())) {
                        auditSink.record(
                                EventOutcome.DENIED_INVALID_FRAME,
                                "",
                                username,
                                ipKey,
                                "channel inactive or pipeline not ready on event loop"
                        );
                        if (cfg.requireTicketForAllTransfers() || !cfg.allowUnsignedTransfersAsOnline()) {
                            event.setResult(PreLoginComponentResult.denied(denyComponent("deny.invalid_frame")));
                        }
                        finishOnce.run();
                        return;
                    }

                    CookieLoginFrameHandler handler = new CookieLoginFrameHandler(
                            cookieKeys,
                            cfg.cookieTimeoutMs(),
                            result -> {
                                try {
                                    handleCookieExchangeResult(
                                            event,
                                            inbound,
                                            channel,
                                            cfg,
                                            engine,
                                            remoteAddress,
                                            ipKey,
                                            cookieKeyToIssuerId,
                                            result
                                    );
                                } catch (Throwable ex) {
                                    logger.warn("Unexpected error processing ChunkVisa transfer cookie for {}", username, ex);
                                    auditSink.record(
                                            EventOutcome.DENIED_INVALID_FRAME,
                                            "",
                                            username,
                                            ipKey,
                                            "unexpected cookie handler error: " + ex.getMessage()
                                    );
                                    event.setResult(PreLoginComponentResult.denied(denyComponent("deny.invalid_frame")));
                                } finally {
                                    finishOnce.run();
                                }
                            }
                    );

                    try {
                        channel.pipeline().addBefore(
                                CookieLoginFrameHandler.MINECRAFT_DECODER_NAME,
                                CookieLoginFrameHandler.HANDLER_NAME,
                                handler
                        );
                    } catch (Throwable ex) {
                        logger.warn("Failed to inject CookieLoginFrameHandler for {}", username, ex);
                        auditSink.record(
                                EventOutcome.DENIED_INVALID_FRAME,
                                "",
                                username,
                                ipKey,
                                "failed to inject login cookie handler: " + ex.getMessage()
                        );
                        if (cfg.requireTicketForAllTransfers() || !cfg.allowUnsignedTransfersAsOnline()) {
                            event.setResult(PreLoginComponentResult.denied(denyComponent("deny.invalid_frame")));
                        }
                        finishOnce.run();
                    }
                });
            } catch (RejectedExecutionException ex) {
                logger.warn("Channel event loop rejected login cookie task for {}: {}", username, ex.getMessage());
                auditSink.record(
                        EventOutcome.DENIED_INVALID_FRAME,
                        "",
                        username,
                        ipKey,
                        "channel event loop rejected login cookie task"
                );
                if (cfg.requireTicketForAllTransfers() || !cfg.allowUnsignedTransfersAsOnline()) {
                    event.setResult(PreLoginComponentResult.denied(denyComponent("deny.invalid_frame")));
                }
                finishOnce.run();
            }
        });
    }

    private void handleCookieExchangeResult(
            PreLoginEvent event,
            InboundConnection inbound,
            Channel channel,
            VelocityVisaConfig cfg,
            FederationPolicyEngine engine,
            InetAddress remoteAddress,
            String ipKey,
            Map<String, String> cookieKeyToIssuerId,
            CookieLoginFrameHandler.CookieExchangeResult result
    ) {
        String username = event.getUsername();

        switch (result.status()) {
            case NO_COOKIE -> {
                if (cfg.requireTicketForAllTransfers() || !cfg.allowUnsignedTransfersAsOnline()) {
                    auditSink.record(
                            EventOutcome.DENIED_POLICY_GATE,
                            "",
                            username,
                            ipKey,
                            "unsigned transfer denied by policy"
                    );
                    event.setResult(PreLoginComponentResult.denied(denyComponent("deny.policy_gate")));
                }
            }
            case INVALID_SIZE, MULTIPLE_COOKIES, PROTOCOL_ERROR, TIMEOUT, CHANNEL_CLOSED -> {
                auditSink.record(
                        EventOutcome.DENIED_INVALID_FRAME,
                        "",
                        username,
                        ipKey,
                        result.status() + ": " + result.errorDetail()
                );
                event.setResult(PreLoginComponentResult.denied(denyComponent("deny.invalid_frame")));
            }
            case MATCHED -> {
                String rawVirtualHost = inbound.getRawVirtualHost()
                        .orElseGet(() -> inbound.getVirtualHost().map(InetSocketAddress::getHostString).orElse(""));
                int localPort = server.getBoundAddress() != null ? server.getBoundAddress().getPort() : 25565;
                int connectionPort = inbound.getVirtualHost().map(InetSocketAddress::getPort).orElse(localPort);

                String matchedIssuerId = cookieKeyToIssuerId.get(result.matchedKey());
                TicketWireCodec.DecodedFrame preCheck;
                try {
                    preCheck = TicketWireCodec.decodeFrame(result.payload());
                } catch (IllegalArgumentException ex) {
                    auditSink.record(EventOutcome.DENIED_INVALID_FRAME, "", username, ipKey, ex.getMessage());
                    event.setResult(PreLoginComponentResult.denied(denyComponent("deny.invalid_frame")));
                    return;
                }
                if (matchedIssuerId == null || !matchedIssuerId.equals(preCheck.ticket().sourceId())) {
                    auditSink.record(
                            EventOutcome.DENIED_UNKNOWN_ISSUER,
                            preCheck.ticket().sourceId(),
                            username,
                            ipKey,
                            "cookie key issuer mismatch: keyOwner=" + matchedIssuerId
                    );
                    event.setResult(PreLoginComponentResult.denied(denyComponent("deny.unknown_issuer")));
                    return;
                }

                int currentVisitorsForIssuer = activeVisitorCountFor(matchedIssuerId);

                FederationPolicyEngine.VerificationRequest request = new FederationPolicyEngine.VerificationRequest(
                        result.payload(),
                        username,
                        rawVirtualHost,
                        connectionPort,
                        remoteAddress,
                        Instant.now().getEpochSecond(),
                        cfg.serverId(),
                        localPort,
                        cfg.checkVirtualHostPort(),
                        currentVisitorsForIssuer,
                        ZoneId.systemDefault(),
                        visitorQuotaSpi
                );

                FederationPolicyEngine.VerificationDecision decision = engine.verifyArrival(request);
                if (!decision.allowed()) {
                    String reasonKey = decision.denyReasonKey();
                    if (reasonKey == null || reasonKey.isBlank()) {
                        reasonKey = "deny.policy_gate";
                    }
                    event.setResult(PreLoginComponentResult.denied(denyComponent(reasonKey)));
                    return;
                }

                VisaTicket ticket = decision.ticket();
                IssuerTrustSpec issuer = decision.issuer();
                String leasedIssuerId = issuer.issuerId();
                AtomicBoolean quotaReleased = new AtomicBoolean(!decision.quotaSlotAcquired());
                Runnable releaseLeaseOnce = () -> {
                    if (quotaReleased.compareAndSet(false, true)) {
                        visitorQuotaSpi.releaseSlot(leasedIssuerId);
                    }
                };

                if (decision.quotaSlotAcquired()) {
                    channel.closeFuture().addListener(future -> releaseLeaseOnce.run());
                    if (!channel.isActive()) {
                        releaseLeaseOnce.run();
                        auditSink.record(
                                EventOutcome.DENIED_INVALID_FRAME,
                                leasedIssuerId,
                                username,
                                ipKey,
                                "channel closed immediately after quota acquisition"
                        );
                        event.setResult(PreLoginComponentResult.denied(denyComponent("deny.invalid_frame")));
                        return;
                    }
                }

                if (decision.forceOfflineDelegated()) {
                    String isolatedName = IdentityIsolator.isolateUsername(
                            cfg.identityPrefix(),
                            issuer.issuerId(),
                            ticket.username()
                    );
                    UUID isolatedUuid = IdentityIsolator.deriveNamespaceUuidV5(
                            issuer.issuerId(),
                            ticket.username()
                    );

                    boolean collision = premiumRegistry == null
                            || premiumRegistry.isProtectedName(ticket.username(), cfg.protectedUsernames(), cfg.opsJsonPath())
                            || premiumRegistry.isProtectedName(isolatedName, cfg.protectedUsernames(), cfg.opsJsonPath())
                            || premiumRegistry.hasPremiumConflict(isolatedName, isolatedUuid);

                    if (collision) {
                        releaseLeaseOnce.run();
                        auditSink.record(
                                EventOutcome.DENIED_COLLISION_GUARD,
                                issuer.issuerId(),
                                ticket.username(),
                                ipKey,
                                "protected or online-mode identity collision for isolated=" + isolatedName
                        );
                        event.setResult(PreLoginComponentResult.denied(denyComponent("deny.collision_guard")));
                        return;
                    }

                    VerifiedArrivalContext ctx = new VerifiedArrivalContext(
                            inbound,
                            ticket,
                            issuer,
                            result.matchedKey(),
                            isolatedUuid,
                            isolatedName,
                            true,
                            System.currentTimeMillis(),
                            releaseLeaseOnce
                    );
                    VerifiedArrivalContext prev = pendingArrivals.put(inbound, ctx);
                    if (prev != null) {
                        prev.releaseLeaseOnce().run();
                    }
                    event.setResult(PreLoginComponentResult.forceOfflineMode());
                    if (cfg.stripMismatchedIdentifiedKey()) {
                        NettyChannelExtractor.stripMismatchedIdentifiedKey(inbound);
                    }
                } else {
                    VerifiedArrivalContext ctx = new VerifiedArrivalContext(
                            inbound,
                            ticket,
                            issuer,
                            result.matchedKey(),
                            null,
                            null,
                            false,
                            System.currentTimeMillis(),
                            releaseLeaseOnce
                    );
                    VerifiedArrivalContext prev = pendingArrivals.put(inbound, ctx);
                    if (prev != null) {
                        prev.releaseLeaseOnce().run();
                    }
                    event.setResult(PreLoginComponentResult.forceOnlineMode());
                }
            }
        }
    }

    @Subscribe(priority = Short.MIN_VALUE)
    public void onGameProfileRequest(GameProfileRequestEvent event) {
        VerifiedArrivalContext ctx = pendingArrivals.remove(event.getConnection());
        if (ctx == null) {
            return;
        }
        GameProfile profile = event.getGameProfile();
        if (ctx.forceOfflineDelegated()) {
            GameProfile rewritten = new GameProfile(
                    ctx.isolatedUuid(),
                    ctx.isolatedName(),
                    profile.getProperties()
            );
            event.setGameProfile(rewritten);
            postProfileArrivals.put(rewritten.getId(), ctx);
        } else {
            postProfileArrivals.put(profile.getId(), ctx);
        }
    }

    @Subscribe
    public void onPostLogin(PostLoginEvent event) {
        Player player = event.getPlayer();
        VerifiedArrivalContext ctx = postProfileArrivals.remove(player.getUniqueId());

        if (player.isOnlineMode() && premiumRegistry != null) {
            if (ctx == null || !ctx.forceOfflineDelegated()) {
                try {
                    premiumRegistry.recordOnlinePlayer(player.getUsername(), player.getUniqueId());
                } catch (Exception ex) {
                    logger.warn("Failed to record online-mode player {} in registry", player.getUsername(), ex);
                }
            }
        }

        if (ctx == null) {
            return;
        }

        VerifiedVisaSession session = new VerifiedVisaSession(
                player,
                player.getUniqueId(),
                player.getUsername(),
                ctx.ticket(),
                ctx.issuer(),
                ctx.matchedCookieKey(),
                ctx.forceOfflineDelegated(),
                System.currentTimeMillis(),
                ctx.releaseLeaseOnce()
        );
        VerifiedVisaSession previous = activeVisitorSessions.put(player.getUniqueId(), session);
        if (previous != null) {
            decrementIssuerVisitorCount(previous.issuer().issuerId());
        }
        activeVisitorsByIssuer
                .computeIfAbsent(ctx.issuer().issuerId(), k -> new AtomicInteger(0))
                .incrementAndGet();

        if (!player.isActive()) {
            activeVisitorSessions.computeIfPresent(player.getUniqueId(), (uuid, existing) -> {
                if (existing != session) {
                    return existing;
                }
                decrementIssuerVisitorCount(existing.issuer().issuerId());
                return null;
            });
            session.releaseLeaseOnce().run();
        }
    }

    @Subscribe
    public void onPlayerEnteredConfiguration(PlayerEnteredConfigurationEvent event) {
        Player player = event.player();
        VerifiedVisaSession session = activeVisitorSessions.get(player.getUniqueId());
        if (session != null && session.markCookieWipedOnce()) {
            try {
                player.storeCookie(Key.key(session.matchedCookieKey()), new byte[0]);
            } catch (Exception ex) {
                logger.warn("Failed to wipe redeemed ChunkVisa cookie for {}", player.getUsername(), ex);
            }
        }
    }

    @Subscribe(priority = Short.MAX_VALUE)
    public void onCookieReceive(CookieReceiveEvent event) {
        Key originalKey = event.getOriginalKey();
        if (originalKey != null && CookieKeyDeriver.NAMESPACE.equals(originalKey.namespace())) {
            event.setResult(CookieReceiveEvent.ForwardResult.handled());
        }
    }

    @Subscribe
    public void onCommandExecute(CommandExecuteEvent event) {
        if (!(event.getCommandSource() instanceof Player player)) {
            return;
        }
        String raw = event.getCommand();
        if (raw == null) {
            return;
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return;
        }
        String[] parts = trimmed.split("\\s+", 3);
        String root = parts[0].toLowerCase(Locale.ROOT);
        if (!"cvisa".equals(root) && !"chunkvisa".equals(root)) {
            return;
        }
        if (parts.length < 2) {
            return;
        }
        String sub = parts[1].toLowerCase(Locale.ROOT);
        if ("go".equals(sub)
                || "send".equals(sub)
                || ("groups".equals(sub) && !player.hasPermission("chunkvisa.admin"))) {
            event.setResult(CommandExecuteEvent.CommandResult.forwardToServer());
        }
    }

    @Subscribe
    public void onServerPreConnect(ServerPreConnectEvent event) {
        if (event.getPreviousServer() != null) {
            return;
        }
        VerifiedVisaSession session = activeVisitorSessions.get(event.getPlayer().getUniqueId());
        if (session == null) {
            return;
        }
        String targetServer = session.issuer().targetBackendServer();
        if (targetServer == null || targetServer.isBlank()) {
            return;
        }
        Optional<RegisteredServer> registeredOpt = server.getServer(targetServer);
        if (registeredOpt.isPresent()) {
            event.setResult(ServerPreConnectEvent.ServerResult.allowed(registeredOpt.get()));
        } else {
            logger.warn(
                    "Target backend server '{}' configured for issuer '{}' is not registered; denying connection for {}",
                    targetServer,
                    session.issuer().issuerId(),
                    event.getPlayer().getUsername()
            );
            event.setResult(ServerPreConnectEvent.ServerResult.denied());
        }
    }

    @Subscribe
    public void onDisconnect(DisconnectEvent event) {
        Player player = event.getPlayer();
        UUID playerUuid = player.getUniqueId();

        activeVisitorSessions.computeIfPresent(playerUuid, (uuid, existing) -> {
            if (existing.player() != player) {
                return existing;
            }
            decrementIssuerVisitorCount(existing.issuer().issuerId());
            existing.releaseLeaseOnce().run();
            return null;
        });

        purgeStalePendingContexts(System.currentTimeMillis());
    }

    public ProxyServer server() {
        return server;
    }

    public Logger logger() {
        return logger;
    }

    public Path dataDirectory() {
        return dataDirectory;
    }

    Object keyReloadLock() {
        return keyReloadLock;
    }

    public VelocityVisaConfig config() {
        RuntimeSnapshot snap = this.runtime;
        return snap == null ? null : snap.config();
    }

    public I18nBundle i18n() {
        RuntimeSnapshot snap = this.runtime;
        return snap == null ? null : snap.i18n();
    }

    public StrictTtlNonceStore nonceStore() {
        RuntimeSnapshot snap = this.runtime;
        return snap == null ? null : snap.nonceStore();
    }

    public VisaAuditSinkSpi auditSink() {
        return auditSink;
    }

    public Optional<Boolean> acceptsTransfersStatus() {
        return acceptsTransfersStatus;
    }

    public Optional<VerifiedVisaSession> activeSession(UUID playerUuid) {
        return Optional.ofNullable(activeVisitorSessions.get(playerUuid));
    }

    public Collection<VerifiedVisaSession> activeSessions() {
        return Collections.unmodifiableCollection(activeVisitorSessions.values());
    }

    public int activeVisitorCountFor(String issuerId) {
        AtomicInteger count = activeVisitorsByIssuer.get(issuerId);
        return count == null ? 0 : Math.max(0, count.get());
    }

    private void decrementIssuerVisitorCount(String issuerId) {
        activeVisitorsByIssuer.computeIfPresent(issuerId, (k, counter) -> {
            int remaining = counter.updateAndGet(v -> Math.max(0, v - 1));
            return remaining == 0 ? null : counter;
        });
    }

    private boolean tryAcquirePendingSlot(String ipKey, int maxPerIp) {
        boolean[] acquired = new boolean[1];
        pendingPerIp.compute(ipKey, (k, existing) -> {
            if (existing == null) {
                acquired[0] = true;
                return new AtomicInteger(1);
            }
            if (existing.get() >= maxPerIp) {
                acquired[0] = false;
                return existing;
            }
            existing.incrementAndGet();
            acquired[0] = true;
            return existing;
        });
        return acquired[0];
    }

    private void releasePendingSlot(String ipKey) {
        pendingPerIp.computeIfPresent(ipKey, (k, counter) -> {
            int remaining = counter.decrementAndGet();
            return remaining <= 0 ? null : counter;
        });
    }

    private void purgeStalePendingContexts(long nowMs) {
        synchronized (pendingArrivals) {
            Iterator<Map.Entry<InboundConnection, VerifiedArrivalContext>> it = pendingArrivals.entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<InboundConnection, VerifiedArrivalContext> entry = it.next();
                if (!entry.getKey().isActive() || (nowMs - entry.getValue().createdAtMs()) > PENDING_CONTEXT_TTL_MS) {
                    VerifiedArrivalContext stale = entry.getValue();
                    it.remove();
                    stale.releaseLeaseOnce().run();
                }
            }
        }
        Iterator<Map.Entry<UUID, VerifiedArrivalContext>> postIt = postProfileArrivals.entrySet().iterator();
        while (postIt.hasNext()) {
            Map.Entry<UUID, VerifiedArrivalContext> entry = postIt.next();
            VerifiedArrivalContext ctx = entry.getValue();
            if (!ctx.connection().isActive() || (nowMs - ctx.createdAtMs()) > PENDING_CONTEXT_TTL_MS) {
                if (postProfileArrivals.remove(entry.getKey(), ctx)) {
                    ctx.releaseLeaseOnce().run();
                }
            }
        }
    }

    private Component denyComponent(String i18nKey) {
        RuntimeSnapshot snap = this.runtime;
        I18nBundle bundle = snap != null ? snap.i18n() : null;
        String message = bundle != null ? bundle.get(i18nKey) : i18nKey;
        return Component.text(message, NamedTextColor.RED);
    }

    private void recordAuditEvent(EventOutcome outcome, String issuerId, String username, String remoteIp, String detail) {
        String safeIssuer = sanitizeLogToken(issuerId, "-", 128);
        String safeUser = sanitizeLogToken(username, "-", 64);
        String safeIp = sanitizeLogToken(remoteIp, "-", 64);
        String safeDetail = sanitizeLogToken(detail, "", MAX_AUDIT_DETAIL_CHARS);

        if (outcome.name().startsWith("DENIED_") || outcome == EventOutcome.DEPARTURE_DENIED) {
            logger.warn(
                    "[ChunkVisa Audit] outcome={} issuer={} user={} ip={} detail={}",
                    outcome,
                    safeIssuer,
                    safeUser,
                    safeIp,
                    safeDetail
            );
        } else {
            logger.info(
                    "[ChunkVisa Audit] outcome={} issuer={} user={} ip={} detail={}",
                    outcome,
                    safeIssuer,
                    safeUser,
                    safeIp,
                    safeDetail
            );
        }
    }

    private static String sanitizeLogToken(String value, String fallback, int maxLen) {
        if (value == null || value.isEmpty()) {
            return fallback;
        }
        int limit = Math.min(value.length(), maxLen);
        StringBuilder sb = new StringBuilder(limit);
        for (int i = 0; i < limit; i++) {
            char ch = value.charAt(i);
            if (ch <= 0x1F || ch == 0x7F) {
                sb.append(' ');
            } else {
                sb.append(ch);
            }
        }
        return sb.length() == 0 ? fallback : sb.toString();
    }

    private static java.util.logging.Logger createJulBridgeLogger(Logger slf4j) {
        java.util.logging.Logger jul = java.util.logging.Logger.getAnonymousLogger();
        jul.setUseParentHandlers(false);
        jul.setLevel(Level.ALL);
        jul.addHandler(new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (record == null) {
                    return;
                }
                String msg = record.getMessage();
                Throwable thrown = record.getThrown();
                Level level = record.getLevel();
                if (level.intValue() >= Level.SEVERE.intValue()) {
                    slf4j.error(msg, thrown);
                } else if (level.intValue() >= Level.WARNING.intValue()) {
                    slf4j.warn(msg, thrown);
                } else if (level.intValue() >= Level.INFO.intValue()) {
                    slf4j.info(msg, thrown);
                } else {
                    slf4j.debug(msg, thrown);
                }
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        });
        return jul;
    }
}
