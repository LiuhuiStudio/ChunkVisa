package com.mrgratitudemc.chunkvisa.paper;

import com.mrgratitudemc.chunkvisa.core.CookieKeyDeriver;
import com.mrgratitudemc.chunkvisa.core.I18nBundle;
import com.mrgratitudemc.chunkvisa.core.IdentityIsolator;
import com.mrgratitudemc.chunkvisa.core.TicketWireCodec;
import com.mrgratitudemc.chunkvisa.spi.IpBindingMode;
import com.mrgratitudemc.chunkvisa.spi.VisaTicket;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.KeyPair;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Level;
import java.util.logging.Logger;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import org.bukkit.Bukkit;
import org.bukkit.NamespacedKey;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Just-In-Time (JIT) same-tick Ed25519 transfer ticket issuer for Paper 1.20.5+.
 *
 * <p>Uses zero compile-time GPL dependencies: optional Floodgate and ViaVersion integration
 * is discovered solely through reflective {@link MethodHandle} lookup.
 */
public final class PaperVisaIssuer implements Listener {

    public static final int MIN_TRANSFER_PROTOCOL = 766;
    private static final String GROUP_PERMISSION_PREFIX = "chunkvisa.group.";

    public enum IssueResult {
        DISPATCHED,
        DENIED_ISSUER_DISABLED,
        DENIED_KEY_MISSING,
        DENIED_TARGET_NOT_FOUND,
        DENIED_PERMISSION,
        DENIED_GROUP_WHITELIST,
        DENIED_COOLDOWN,
        DENIED_BEDROCK_UNSUPPORTED,
        DENIED_PROTOCOL_TOO_OLD,
        DENIED_INTERNAL_ERROR
    }

    private final JavaPlugin plugin;
    private final Logger logger;
    private final MiniMessage miniMessage;
    private final ConcurrentHashMap<UUID, Long> cooldownUntilMs = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, AtomicInteger> groupRoundRobin = new ConcurrentHashMap<>();

    private volatile PaperVisaConfig config;
    private volatile KeyPair keyPair;
    private volatile I18nBundle i18n;

    private final FloodgateProbe floodgateProbe;
    private final ViaVersionProbe viaVersionProbe;

    public PaperVisaIssuer(
            JavaPlugin plugin,
            PaperVisaConfig config,
            KeyPair keyPair,
            I18nBundle i18n
    ) {
        this.plugin = plugin;
        this.logger = plugin.getLogger();
        this.miniMessage = MiniMessage.miniMessage();
        this.config = config;
        this.keyPair = keyPair;
        this.i18n = i18n;
        this.floodgateProbe = FloodgateProbe.initialize(logger);
        this.viaVersionProbe = ViaVersionProbe.initialize(logger);
    }

    public void updateRuntime(PaperVisaConfig newConfig, KeyPair newKeyPair, I18nBundle newI18n) {
        this.config = newConfig;
        this.keyPair = newKeyPair;
        this.i18n = newI18n;
    }

    /**
     * Resolves a target or server group, validates departure gates and client compatibility,
     * signs a short-lived Ed25519 ticket, and dispatches {@code storeCookie} + {@code transfer}
     * atomically in the exact same server tick.
     */
    public IssueResult issueAndTransfer(Player player, String targetOrGroupKey, boolean bypassGates) {
        return issueAndTransfer(player, targetOrGroupKey, bypassGates, true);
    }

    /**
     * Resolves a target or server group, validates departure gates and client compatibility,
     * signs a short-lived Ed25519 ticket, and dispatches {@code storeCookie} + {@code transfer}
     * atomically in the exact same server tick.
     *
     * @param notifyPlayerOnConfigError if {@code false}, suppresses sending admin/configuration
     *     errors (disabled mode, missing key, unknown target, internal error) to {@code player}
     *     so an admin caller of {@code /cvisa send} can report them directly instead.
     */
    public IssueResult issueAndTransfer(
            Player player,
            String targetOrGroupKey,
            boolean bypassGates,
            boolean notifyPlayerOnConfigError
    ) {
        PaperVisaConfig currentConfig = this.config;
        KeyPair currentKeyPair = this.keyPair;
        I18nBundle currentI18n = this.i18n;

        if (!currentConfig.isIssuerEnabled()) {
            if (notifyPlayerOnConfigError) {
                sendLocalized(player, currentI18n, "issuer.disabled", Map.of());
            }
            return IssueResult.DENIED_ISSUER_DISABLED;
        }
        if (currentKeyPair == null) {
            if (notifyPlayerOnConfigError) {
                sendLocalized(player, currentI18n, "issuer.key-missing", Map.of());
            }
            return IssueResult.DENIED_KEY_MISSING;
        }

        TargetResolution resolution = resolveTargetOrGroup(currentConfig, player, targetOrGroupKey, bypassGates);
        if (resolution.target() == null) {
            IssueResult failure = resolution.failure();
            if (failure == IssueResult.DENIED_PERMISSION) {
                if (notifyPlayerOnConfigError) {
                    sendLocalized(player, currentI18n, "common.no-permission", Map.of());
                }
            } else if (failure == IssueResult.DENIED_GROUP_WHITELIST) {
                if (notifyPlayerOnConfigError) {
                    sendLocalized(player, currentI18n, "issuer.group-not-allowed",
                            Map.of("target", escapeMiniMessage(targetOrGroupKey)));
                }
            } else if (notifyPlayerOnConfigError) {
                sendLocalized(player, currentI18n, "issuer.target-not-found",
                        Map.of("target", escapeMiniMessage(targetOrGroupKey)));
            }
            return failure;
        }
        PaperVisaConfig.TargetSpec target = resolution.target();

        if (!bypassGates) {
            if (!target.permission().isEmpty() && !player.hasPermission(target.permission())) {
                sendLocalized(player, currentI18n, "common.no-permission", Map.of());
                return IssueResult.DENIED_PERMISSION;
            }
            if (!matchesAllowedPlayerGroups(player, target.allowedPlayerGroups())) {
                sendLocalized(player, currentI18n, "issuer.group-not-allowed",
                        Map.of("target", escapeMiniMessage(target.alias())));
                return IssueResult.DENIED_GROUP_WHITELIST;
            }
            if (target.cooldownSeconds() > 0) {
                long nowMs = System.currentTimeMillis();
                Long untilMs = cooldownUntilMs.get(player.getUniqueId());
                if (untilMs != null && nowMs < untilMs) {
                    long remainingSec = Math.max(1L, (untilMs - nowMs + 999L) / 1000L);
                    sendLocalized(player, currentI18n, "issuer.cooldown",
                            Map.of("seconds", String.valueOf(remainingSec)));
                    return IssueResult.DENIED_COOLDOWN;
                }
            }
        }

        if (floodgateProbe.isFloodgatePlayer(player.getUniqueId())) {
            if (!target.bedrockHost().isEmpty()) {
                sendLocalized(player, currentI18n, "issuer.bedrock-guide", Map.of(
                        "target", escapeMiniMessage(target.alias()),
                        "host", escapeMiniMessage(target.bedrockHost()),
                        "port", String.valueOf(target.bedrockPort())
                ));
            } else {
                sendLocalized(player, currentI18n, "issuer.bedrock-unsupported", Map.of(
                        "target", escapeMiniMessage(target.alias())
                ));
            }
            return IssueResult.DENIED_BEDROCK_UNSUPPORTED;
        }

        int clientProtocol = resolveClientProtocol(player);
        if (clientProtocol > 0 && clientProtocol < MIN_TRANSFER_PROTOCOL) {
            sendLocalized(player, currentI18n, "issuer.protocol-too-old", Map.of(
                    "target", escapeMiniMessage(target.alias()),
                    "host", escapeMiniMessage(target.host()),
                    "port", String.valueOf(target.port()),
                    "protocol", String.valueOf(clientProtocol)
            ));
            return IssueResult.DENIED_PROTOCOL_TOO_OLD;
        }

        try {
            InetSocketAddress socketAddress = player.getAddress();
            InetAddress inetAddress = socketAddress == null ? null : socketAddress.getAddress();
            byte[] subnetHash;
            if (target.ipBinding() == IpBindingMode.NONE) {
                subnetHash = inetAddress == null
                        ? new byte[8]
                        : IdentityIsolator.computeSubnetHash(inetAddress, IpBindingMode.NONE);
            } else {
                if (inetAddress == null) {
                    logger.warning("Cannot bind client IP for " + player.getName()
                            + ": player remote address is unavailable.");
                    if (notifyPlayerOnConfigError) {
                        sendLocalized(player, currentI18n, "issuer.internal-error", Map.of());
                    }
                    return IssueResult.DENIED_INTERNAL_ERROR;
                }
                subnetHash = IdentityIsolator.computeSubnetHash(inetAddress, target.ipBinding());
            }

            int flags = 0;
            if (Bukkit.getOnlineMode()) {
                flags |= VisaTicket.FLAG_UPSTREAM_VERIFIED;
            }
            if (target.ipBinding() != IpBindingMode.NONE) {
                flags |= VisaTicket.FLAG_SUBNET_BOUND;
            }
            if (target.allowReturn()) {
                flags |= VisaTicket.FLAG_ALLOW_RETURN;
            }

            String normalizedHost = IdentityIsolator.normalizeVirtualHost(target.host());
            if (normalizedHost == null || normalizedHost.isBlank()) {
                normalizedHost = target.host();
            }

            long issuedAtSec = Instant.now().getEpochSecond();
            byte[] wireBytes = TicketWireCodec.encodeAndSign(
                    currentKeyPair.getPrivate(),
                    currentKeyPair.getPublic(),
                    flags,
                    currentConfig.issuerId(),
                    target.targetAud(),
                    normalizedHost,
                    target.port(),
                    player.getName(),
                    player.getUniqueId(),
                    target.groupTags(),
                    target.badgeId(),
                    subnetHash,
                    issuedAtSec,
                    currentConfig.ticketTtlSeconds()
            );

            byte[] pubEncoded = currentKeyPair.getPublic().getEncoded();
            String fullCookieKey = CookieKeyDeriver.deriveFullKey(pubEncoded, target.targetAud());
            NamespacedKey cookieKey = NamespacedKey.fromString(fullCookieKey);
            if (cookieKey == null) {
                logger.severe("Derived cookie key is not a valid NamespacedKey: " + fullCookieKey);
                if (notifyPlayerOnConfigError) {
                    sendLocalized(player, currentI18n, "issuer.internal-error", Map.of());
                }
                return IssueResult.DENIED_INTERNAL_ERROR;
            }

            Runnable atomicDispatch = () -> {
                if (!player.isOnline()) {
                    return;
                }
                sendLocalized(player, currentI18n, "issuer.dispatching", Map.of(
                        "target", escapeMiniMessage(target.alias()),
                        "host", escapeMiniMessage(target.host()),
                        "port", String.valueOf(target.port())
                ));
                // Atomic same-tick sequence: store signed cookie immediately before transfer packet.
                player.storeCookie(cookieKey, wireBytes);
                player.transfer(target.host(), target.port());
                if (!bypassGates && target.cooldownSeconds() > 0) {
                    cooldownUntilMs.put(
                            player.getUniqueId(),
                            System.currentTimeMillis() + (target.cooldownSeconds() * 1000L)
                    );
                }
            };

            if (Bukkit.isPrimaryThread()) {
                atomicDispatch.run();
            } else {
                Bukkit.getScheduler().runTask(plugin, atomicDispatch);
            }
            return IssueResult.DISPATCHED;
        } catch (Exception ex) {
            logger.log(Level.SEVERE, "Failed to issue ChunkVisa ticket for " + player.getName()
                    + " -> " + target.alias(), ex);
            if (notifyPlayerOnConfigError) {
                sendLocalized(player, currentI18n, "issuer.internal-error", Map.of());
            }
            return IssueResult.DENIED_INTERNAL_ERROR;
        }
    }

    public boolean canPlayerAccessTarget(Player player, PaperVisaConfig.TargetSpec target) {
        if (!target.enabled()) {
            return false;
        }
        if (!target.permission().isEmpty() && !player.hasPermission(target.permission())) {
            return false;
        }
        return matchesAllowedPlayerGroups(player, target.allowedPlayerGroups());
    }

    private record TargetResolution(PaperVisaConfig.TargetSpec target, IssueResult failure) {
        static TargetResolution ok(PaperVisaConfig.TargetSpec target) {
            return new TargetResolution(target, null);
        }

        static TargetResolution fail(IssueResult failure) {
            return new TargetResolution(null, failure);
        }
    }

    private TargetResolution resolveTargetOrGroup(
            PaperVisaConfig currentConfig,
            Player player,
            String targetOrGroupKey,
            boolean bypassGates
    ) {
        if (targetOrGroupKey == null || targetOrGroupKey.isBlank()) {
            return TargetResolution.fail(IssueResult.DENIED_TARGET_NOT_FOUND);
        }
        String normalized = targetOrGroupKey.trim().toLowerCase(Locale.ROOT);
        Optional<PaperVisaConfig.TargetSpec> direct = currentConfig.findTarget(normalized);
        if (direct.isPresent()) {
            return direct.get().enabled()
                    ? TargetResolution.ok(direct.get())
                    : TargetResolution.fail(IssueResult.DENIED_TARGET_NOT_FOUND);
        }

        List<PaperVisaConfig.TargetSpec> groupTargets = currentConfig.findEnabledTargetsInGroup(normalized);
        if (groupTargets.isEmpty()) {
            return TargetResolution.fail(IssueResult.DENIED_TARGET_NOT_FOUND);
        }

        List<PaperVisaConfig.TargetSpec> candidates = groupTargets;
        if (!bypassGates) {
            boolean anyPermitted = false;
            List<PaperVisaConfig.TargetSpec> accessible = new ArrayList<>();
            for (PaperVisaConfig.TargetSpec spec : groupTargets) {
                boolean hasPerm = spec.permission().isEmpty() || player.hasPermission(spec.permission());
                if (hasPerm) {
                    anyPermitted = true;
                    if (matchesAllowedPlayerGroups(player, spec.allowedPlayerGroups())) {
                        accessible.add(spec);
                    }
                }
            }
            if (accessible.isEmpty()) {
                return TargetResolution.fail(
                        anyPermitted ? IssueResult.DENIED_GROUP_WHITELIST : IssueResult.DENIED_PERMISSION
                );
            }
            candidates = accessible;
        }

        AtomicInteger cursor = groupRoundRobin.computeIfAbsent(normalized, k -> new AtomicInteger(0));
        int idx = Math.floorMod(cursor.getAndIncrement(), candidates.size());
        return TargetResolution.ok(candidates.get(idx));
    }

    private boolean matchesAllowedPlayerGroups(Player player, List<String> allowedGroups) {
        if (allowedGroups == null || allowedGroups.isEmpty()) {
            return true;
        }
        for (String group : allowedGroups) {
            if (player.hasPermission(GROUP_PERMISSION_PREFIX + group)) {
                return true;
            }
        }
        return false;
    }

    private int resolveClientProtocol(Player player) {
        int viaProto = viaVersionProbe.getPlayerProtocolVersion(player.getUniqueId());
        if (viaProto > 0) {
            return viaProto;
        }
        try {
            return player.getProtocolVersion();
        } catch (Throwable ignored) {
            return -1;
        }
    }

    private void sendLocalized(Player player, I18nBundle bundle, String key, Map<String, String> params) {
        String prefix = bundle.get("prefix");
        String body = params.isEmpty() ? bundle.get(key) : bundle.get(key, params);
        Component component = miniMessage.deserialize(prefix + body);
        player.sendMessage(component);
    }

    public static String escapeMiniMessage(String raw) {
        if (raw == null) {
            return "";
        }
        return raw.replace("\\", "\\\\").replace("<", "\\<");
    }

    @EventHandler
    public void onPlayerQuit(PlayerQuitEvent event) {
        cooldownUntilMs.remove(event.getPlayer().getUniqueId());
    }

    /**
     * Zero-import reflective bridge for optional Floodgate Bedrock detection.
     */
    private static final class FloodgateProbe {
        private final MethodHandle getInstanceHandle;
        private final MethodHandle isFloodgatePlayerHandle;

        private FloodgateProbe(MethodHandle getInstanceHandle, MethodHandle isFloodgatePlayerHandle) {
            this.getInstanceHandle = getInstanceHandle;
            this.isFloodgatePlayerHandle = isFloodgatePlayerHandle;
        }

        static FloodgateProbe initialize(Logger logger) {
            try {
                Class<?> apiClass = Class.forName("org.geysermc.floodgate.api.FloodgateApi");
                MethodHandles.Lookup lookup = MethodHandles.publicLookup();
                MethodHandle getInstance = lookup.findStatic(
                        apiClass,
                        "getInstance",
                        MethodType.methodType(apiClass)
                );
                MethodHandle isFloodgate = lookup.findVirtual(
                        apiClass,
                        "isFloodgatePlayer",
                        MethodType.methodType(boolean.class, UUID.class)
                );
                logger.info("Detected optional FloodgateApi via zero-import MethodHandle bridge.");
                return new FloodgateProbe(getInstance, isFloodgate);
            } catch (ClassNotFoundException ignored) {
                return new FloodgateProbe(null, null);
            } catch (Throwable ex) {
                logger.warning("FloodgateApi found on classpath but MethodHandle binding failed: "
                        + ex.getMessage());
                return new FloodgateProbe(null, null);
            }
        }

        boolean isFloodgatePlayer(UUID uuid) {
            if (getInstanceHandle == null || isFloodgatePlayerHandle == null || uuid == null) {
                return false;
            }
            try {
                Object api = getInstanceHandle.invoke();
                if (api == null) {
                    return false;
                }
                return (boolean) isFloodgatePlayerHandle.invoke(api, uuid);
            } catch (Throwable ignored) {
                return false;
            }
        }
    }

    /**
     * Zero-import reflective bridge for optional ViaVersion client protocol detection.
     */
    private static final class ViaVersionProbe {
        private final MethodHandle getApiHandle;
        private final MethodHandle getPlayerVersionHandle;

        private ViaVersionProbe(MethodHandle getApiHandle, MethodHandle getPlayerVersionHandle) {
            this.getApiHandle = getApiHandle;
            this.getPlayerVersionHandle = getPlayerVersionHandle;
        }

        static ViaVersionProbe initialize(Logger logger) {
            try {
                Class<?> viaClass = Class.forName("com.viaversion.viaversion.api.Via");
                Class<?> viaApiClass = Class.forName("com.viaversion.viaversion.api.ViaAPI");
                MethodHandles.Lookup lookup = MethodHandles.publicLookup();
                MethodHandle getApi = lookup.findStatic(
                        viaClass,
                        "getAPI",
                        MethodType.methodType(viaApiClass)
                );
                MethodHandle getVersion = lookup.findVirtual(
                        viaApiClass,
                        "getPlayerVersion",
                        MethodType.methodType(int.class, UUID.class)
                );
                logger.info("Detected optional ViaVersion API via zero-import MethodHandle bridge.");
                return new ViaVersionProbe(getApi, getVersion);
            } catch (ClassNotFoundException ignored) {
                return new ViaVersionProbe(null, null);
            } catch (Throwable ex) {
                logger.warning("ViaVersion found on classpath but MethodHandle binding failed: "
                        + ex.getMessage());
                return new ViaVersionProbe(null, null);
            }
        }

        int getPlayerProtocolVersion(UUID uuid) {
            if (getApiHandle == null || getPlayerVersionHandle == null || uuid == null) {
                return -1;
            }
            try {
                Object api = getApiHandle.invoke();
                if (api == null) {
                    return -1;
                }
                return (int) getPlayerVersionHandle.invoke(api, uuid);
            } catch (Throwable ignored) {
                return -1;
            }
        }
    }
}
