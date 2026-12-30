package com.mrgratitudemc.chunkvisa.velocity;

import com.mrgratitudemc.chunkvisa.core.CookieKeyDeriver;
import com.mrgratitudemc.chunkvisa.core.Ed25519KeySupport;
import com.mrgratitudemc.chunkvisa.core.IdentityIsolator;
import com.mrgratitudemc.chunkvisa.core.StrictTtlNonceStore;
import com.mrgratitudemc.chunkvisa.core.TicketWireCodec;
import com.mrgratitudemc.chunkvisa.spi.IpBindingMode;
import com.mrgratitudemc.chunkvisa.spi.IssuerTrustSpec;
import com.mrgratitudemc.chunkvisa.spi.VisaAuditSinkSpi.EventOutcome;
import com.mrgratitudemc.chunkvisa.spi.VisaTicket;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.proxy.Player;
import net.kyori.adventure.key.Key;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.KeyPair;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Administrative and federated return command handler for {@code /chunkvisa} ({@code /cvisa}).
 */
public final class VelocityVisaCommand implements SimpleCommand {

    private static final String ADMIN_PERMISSION = "chunkvisa.admin";
    private static final int DEFAULT_MINECRAFT_PORT = 25565;
    private static final long RETURN_COOLDOWN_MS = 2000L;

    private final VelocityVisaPlugin plugin;

    public VelocityVisaCommand(VelocityVisaPlugin plugin) {
        this.plugin = plugin;
    }

    @Override
    public void execute(Invocation invocation) {
        CommandSource source = invocation.source();
        String[] args = invocation.arguments();

        if (args.length == 0) {
            sendHelp(source);
            return;
        }

        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "return" -> handleReturn(source);
            case "status" -> {
                if (requireAdmin(source)) {
                    handleStatus(source);
                }
            }
            case "visitors" -> {
                if (requireAdmin(source)) {
                    handleVisitors(source);
                }
            }
            case "groups" -> {
                if (requireAdmin(source)) {
                    handleGroups(source);
                }
            }
            case "keygen" -> {
                if (requireAdmin(source)) {
                    boolean force = args.length > 1 && "--force".equalsIgnoreCase(args[1]);
                    handleKeygen(source, force);
                }
            }
            case "reload" -> {
                if (requireAdmin(source)) {
                    handleReload(source);
                }
            }
            default -> sendHelp(source);
        }
    }

    @Override
    public List<String> suggest(Invocation invocation) {
        CommandSource source = invocation.source();
        String[] args = invocation.arguments();
        List<String> suggestions = new ArrayList<>();

        if (args.length <= 1) {
            String prefix = args.length == 0 ? "" : args[0].toLowerCase(Locale.ROOT);
            if (isReturnEligible(source) && "return".startsWith(prefix)) {
                suggestions.add("return");
            }
            if (source.hasPermission(ADMIN_PERMISSION)) {
                for (String adminCmd : List.of("status", "visitors", "groups", "keygen", "reload")) {
                    if (adminCmd.startsWith(prefix)) {
                        suggestions.add(adminCmd);
                    }
                }
            }
        } else if (args.length == 2
                && "keygen".equalsIgnoreCase(args[0])
                && source.hasPermission(ADMIN_PERMISSION)
                && "--force".startsWith(args[1].toLowerCase(Locale.ROOT))) {
            suggestions.add("--force");
        }
        return suggestions;
    }

    private void handleReturn(CommandSource source) {
        if (!(source instanceof Player player)) {
            source.sendMessage(Component.text("Return is not available for this command source.", NamedTextColor.GRAY));
            return;
        }

        Optional<VelocityVisaPlugin.VerifiedVisaSession> sessionOpt = plugin.activeSession(player.getUniqueId());
        if (sessionOpt.isEmpty()) {
            source.sendMessage(Component.text("Return is not available for your current session.", NamedTextColor.GRAY));
            return;
        }

        VelocityVisaPlugin.VerifiedVisaSession session = sessionOpt.get();
        IssuerTrustSpec issuer = session.issuer();
        if (!session.ticket().isReturnRequested() || !issuer.allowReturn() || issuer.returnEndpoint().isBlank()) {
            source.sendMessage(Component.text("Return is not available for your current session.", NamedTextColor.GRAY));
            return;
        }

        HostAndPort target = parseEndpoint(issuer.returnEndpoint());
        if (target == null) {
            plugin.logger().warn(
                    "Invalid return-endpoint '{}' configured for issuer '{}'",
                    issuer.returnEndpoint(),
                    issuer.issuerId()
            );
            source.sendMessage(Component.text("Return is temporarily unavailable.", NamedTextColor.RED));
            return;
        }

        if (!session.tryAcquireReturnCooldown(System.currentTimeMillis(), RETURN_COOLDOWN_MS)) {
            source.sendMessage(Component.text("Please wait a moment before returning again.", NamedTextColor.YELLOW));
            return;
        }

        VelocityVisaConfig cfg = plugin.config();
        if (cfg != null && cfg.hasReturnSigningKeypair() && !issuer.returnTargetAud().isBlank()) {
            try {
                InetSocketAddress remoteSocket = player.getRemoteAddress();
                InetAddress remoteAddr = remoteSocket != null ? remoteSocket.getAddress() : null;
                IpBindingMode bindingMode = issuer.ipBindingMode();
                byte[] subnetHash = IdentityIsolator.computeSubnetHash(remoteAddr, bindingMode);

                int flags = VisaTicket.FLAG_UPSTREAM_VERIFIED;
                if (bindingMode != IpBindingMode.NONE && remoteAddr != null) {
                    flags |= VisaTicket.FLAG_SUBNET_BOUND;
                }

                // Use the player's upstream Minecraft username so it matches the client's LoginStart on arrival
                String upstreamUsername = session.ticket().username();
                UUID upstreamUuid = session.ticket().upstreamUuid();

                byte[] returnTicketWire = TicketWireCodec.encodeAndSign(
                        cfg.returnPrivateKey(),
                        cfg.returnPublicKey(),
                        flags,
                        cfg.serverId(),
                        issuer.returnTargetAud(),
                        target.host(),
                        target.port(),
                        upstreamUsername,
                        upstreamUuid,
                        List.of(),
                        "",
                        subnetHash,
                        Instant.now().getEpochSecond(),
                        TicketWireCodec.DEFAULT_TTL_SECONDS
                );

                String returnCookieKey = CookieKeyDeriver.deriveFullKey(
                        cfg.returnPublicKeyEncoded(),
                        issuer.returnTargetAud()
                );
                player.storeCookie(Key.key(returnCookieKey), returnTicketWire);
                plugin.auditSink().record(
                        EventOutcome.RETURN_ISSUED,
                        issuer.issuerId(),
                        upstreamUsername,
                        remoteAddr != null ? remoteAddr.getHostAddress() : "unknown",
                        "returnTargetAud=" + issuer.returnTargetAud()
                );
            } catch (Exception ex) {
                plugin.logger().warn("Failed to JIT-sign return ticket for {}", player.getUsername(), ex);
                source.sendMessage(Component.text("Failed to issue signed return ticket.", NamedTextColor.RED));
                return;
            }
        }

        String returningMessage = plugin.i18n() != null
                ? plugin.i18n().get("transfer.returned", Map.of("source", issuer.issuerId()))
                : "Returning to upstream server " + issuer.issuerId() + "...";
        player.sendMessage(Component.text(returningMessage, NamedTextColor.AQUA));
        player.transferToHost(InetSocketAddress.createUnresolved(target.host(), target.port()));
    }

    private void handleStatus(CommandSource source) {
        VelocityVisaConfig cfg = plugin.config();
        StrictTtlNonceStore store = plugin.nonceStore();
        if (cfg == null) {
            source.sendMessage(Component.text("ChunkVisa configuration is not loaded.", NamedTextColor.RED));
            return;
        }

        String acceptsTransfers = plugin.acceptsTransfersStatus()
                .map(b -> b ? "true" : "false (WARNING)")
                .orElse("unknown");

        source.sendMessage(Component.text("=== ChunkVisa Velocity Verifier Status ===", NamedTextColor.GOLD));
        source.sendMessage(Component.text("Server ID (target_aud): " + cfg.serverId(), NamedTextColor.GRAY));
        source.sendMessage(Component.text("Velocity accepts-transfers: " + acceptsTransfers, NamedTextColor.GRAY));
        source.sendMessage(Component.text("Trusted Issuers: " + cfg.allIssuers().size(), NamedTextColor.GRAY));
        source.sendMessage(Component.text("Active Federated Visitors: " + plugin.activeSessions().size(), NamedTextColor.GRAY));
        source.sendMessage(Component.text(
                "Active Unexpired Nonces: " + (store == null ? 0 : store.activeEntryCount()),
                NamedTextColor.GRAY
        ));
        source.sendMessage(Component.text(
                "Return Signing Keypair: " + (cfg.hasReturnSigningKeypair() ? "loaded" : "not configured"),
                NamedTextColor.GRAY
        ));

        for (IssuerTrustSpec issuer : cfg.allIssuers()) {
            int active = plugin.activeVisitorCountFor(issuer.issuerId());
            String cap = issuer.maxConcurrentVisitors() > 0 ? "/" + issuer.maxConcurrentVisitors() : "/unlimited";
            source.sendMessage(Component.text(
                    " - " + issuer.issuerId()
                            + " [tier=" + issuer.trustTier()
                            + ", policy=" + issuer.sessionPolicy()
                            + (issuer.isDelegatedSessionActive() ? " (delegated-active)" : "")
                            + ", visitors=" + active + cap + "]",
                    NamedTextColor.WHITE
            ));
        }
    }

    private void handleVisitors(CommandSource source) {
        Collection<VelocityVisaPlugin.VerifiedVisaSession> sessions = plugin.activeSessions();
        source.sendMessage(Component.text("=== Active Federated Visitors (" + sessions.size() + ") ===", NamedTextColor.GOLD));
        if (sessions.isEmpty()) {
            source.sendMessage(Component.text("No active federated visitors.", NamedTextColor.GRAY));
            return;
        }
        for (VelocityVisaPlugin.VerifiedVisaSession s : sessions) {
            String mode = s.forceOfflineDelegated() ? "FEDERATED_DELEGATED" : "MOJANG_STRICT";
            String badge = s.ticket().badgeId().isEmpty() ? "-" : s.ticket().badgeId();
            source.sendMessage(Component.text(
                    " - " + s.playerUsername()
                            + " (upstream=" + s.ticket().username()
                            + ", issuer=" + s.issuer().issuerId()
                            + ", tier=" + s.issuer().trustTier()
                            + ", mode=" + mode
                            + ", badge=" + badge + ")",
                    NamedTextColor.WHITE
            ));
        }
    }

    private void handleGroups(CommandSource source) {
        VelocityVisaConfig cfg = plugin.config();
        if (cfg == null || cfg.groups().isEmpty()) {
            source.sendMessage(Component.text("No server groups configured.", NamedTextColor.GRAY));
            return;
        }
        source.sendMessage(Component.text("=== Configured Server Groups ===", NamedTextColor.GOLD));
        for (Map.Entry<String, List<String>> entry : cfg.groups().entrySet()) {
            source.sendMessage(Component.text(
                    " - " + entry.getKey() + ": " + String.join(", ", entry.getValue()),
                    NamedTextColor.WHITE
            ));
        }
    }

    private void handleKeygen(CommandSource source, boolean force) {
        synchronized (plugin.keyReloadLock()) {
            VelocityVisaConfig cfg = plugin.config();
            String privRel = cfg != null ? cfg.returnPrivateKeyFile() : "keys/private.key";
            String pubRel = cfg != null ? cfg.returnPublicKeyFile() : "keys/public.key";
            Optional<Path> privPathOpt = VelocityVisaConfig.resolveWithinDataDir(plugin.dataDirectory(), privRel);
            Optional<Path> pubPathOpt = VelocityVisaConfig.resolveWithinDataDir(plugin.dataDirectory(), pubRel);
            if (privPathOpt.isEmpty() || pubPathOpt.isEmpty()) {
                plugin.logger().warn(
                        "Rejected keygen target path outside data directory (private='{}', public='{}')",
                        privRel,
                        pubRel
                );
                source.sendMessage(Component.text(
                        "Key file paths must stay inside the ChunkVisa plugin data directory.",
                        NamedTextColor.RED
                ));
                return;
            }
            Path privPath = privPathOpt.get();
            Path pubPath = pubPathOpt.get();

            if (!force && (Files.exists(privPath) || Files.exists(pubPath))) {
                source.sendMessage(Component.text(
                        "Key files already exist at " + privPath + " / " + pubPath + ". Re-run with '/cvisa keygen --force' to overwrite.",
                        NamedTextColor.YELLOW
                ));
                return;
            }

            try {
                if (privPath.getParent() != null) {
                    Files.createDirectories(privPath.getParent());
                }
                if (pubPath.getParent() != null) {
                    Files.createDirectories(pubPath.getParent());
                }

                KeyPair keyPair = Ed25519KeySupport.generateKeyPair();
                String privBase64 = Ed25519KeySupport.encodePrivateKeyBase64(keyPair.getPrivate());
                String pubBase64 = Ed25519KeySupport.encodePublicKeyBase64(keyPair.getPublic());
                String kidHex = Ed25519KeySupport.toHex(Ed25519KeySupport.computeKid(keyPair.getPublic()));

                writeFileAtomically(privPath, privBase64 + System.lineSeparator(), true);
                writeFileAtomically(pubPath, pubBase64 + System.lineSeparator(), false);

                String serverId = cfg != null ? cfg.serverId() : "velocity-verifier-1";
                source.sendMessage(Component.text("Generated new Ed25519 keypair (kid=" + kidHex + ")", NamedTextColor.GREEN));
                source.sendMessage(Component.text("Private key saved: " + privPath, NamedTextColor.GRAY));
                source.sendMessage(Component.text("Public key saved:  " + pubPath, NamedTextColor.GRAY));
                source.sendMessage(Component.text("Paste into partner verifier config.yml under 'issuers:':", NamedTextColor.GOLD));
                source.sendMessage(Component.text("  " + serverId + ":", NamedTextColor.WHITE));
                source.sendMessage(Component.text("    public-key-ed25519: \"" + pubBase64 + "\"", NamedTextColor.WHITE));
                source.sendMessage(Component.text("    trust-tier: ALLY", NamedTextColor.WHITE));
                source.sendMessage(Component.text("    upstream-session-policy: MOJANG_STRICT", NamedTextColor.WHITE));
                source.sendMessage(Component.text("Run '/cvisa reload' to activate the new keypair for return signing.", NamedTextColor.YELLOW));
            } catch (IOException ex) {
                plugin.logger().error("Failed to generate Ed25519 keypair", ex);
                source.sendMessage(Component.text("Failed to write key files: " + ex.getMessage(), NamedTextColor.RED));
            }
        }
    }

    private void writeFileAtomically(Path target, String content, boolean ownerOnly) throws IOException {
        Path parent = target.getParent();
        if (parent == null) {
            throw new IOException("Target path has no parent directory: " + target);
        }
        Path tempFile = Files.createTempFile(parent, "chunkvisa-key-", ".tmp");
        try {
            if (ownerOnly) {
                applyOwnerOnlyPermissions(tempFile);
            }
            Files.writeString(tempFile, content, StandardCharsets.UTF_8);
            try {
                Files.move(tempFile, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(tempFile, target, StandardCopyOption.REPLACE_EXISTING);
            }
            if (ownerOnly) {
                applyOwnerOnlyPermissions(target);
            }
        } finally {
            try {
                Files.deleteIfExists(tempFile);
            } catch (IOException ignored) {
                // Best-effort cleanup if move failed.
            }
        }
    }

    private void applyOwnerOnlyPermissions(Path path) {
        try {
            PosixFileAttributeView posixView = Files.getFileAttributeView(path, PosixFileAttributeView.class);
            if (posixView != null) {
                posixView.setPermissions(PosixFilePermissions.fromString("rw-------"));
                return;
            }
            AclFileAttributeView aclView = Files.getFileAttributeView(path, AclFileAttributeView.class);
            if (aclView != null) {
                UserPrincipal owner = aclView.getOwner();
                Set<AclEntryPermission> perms = EnumSet.of(
                        AclEntryPermission.READ_DATA,
                        AclEntryPermission.WRITE_DATA,
                        AclEntryPermission.APPEND_DATA,
                        AclEntryPermission.READ_NAMED_ATTRS,
                        AclEntryPermission.WRITE_NAMED_ATTRS,
                        AclEntryPermission.READ_ATTRIBUTES,
                        AclEntryPermission.WRITE_ATTRIBUTES,
                        AclEntryPermission.DELETE,
                        AclEntryPermission.READ_ACL,
                        AclEntryPermission.WRITE_ACL,
                        AclEntryPermission.WRITE_OWNER,
                        AclEntryPermission.SYNCHRONIZE
                );
                AclEntry ownerEntry = AclEntry.newBuilder()
                        .setType(AclEntryType.ALLOW)
                        .setPrincipal(owner)
                        .setPermissions(perms)
                        .build();
                aclView.setAcl(List.of(ownerEntry));
            }
        } catch (IOException | UnsupportedOperationException | SecurityException ex) {
            plugin.logger().warn("Could not restrict owner-only permissions on {}: {}", path, ex.getMessage());
        }
    }

    private void handleReload(CommandSource source) {
        try {
            plugin.reloadConfiguration(false);
            VelocityVisaConfig cfg = plugin.config();
            source.sendMessage(Component.text(
                    "Reloaded ChunkVisa configuration (server-id=" + cfg.serverId()
                            + ", issuers=" + cfg.allIssuers().size() + ").",
                    NamedTextColor.GREEN
            ));
        } catch (IOException ex) {
            plugin.logger().error("Failed to reload ChunkVisa configuration", ex);
            source.sendMessage(Component.text("Reload failed: " + ex.getMessage(), NamedTextColor.RED));
        }
    }

    private void sendHelp(CommandSource source) {
        boolean isAdmin = source.hasPermission(ADMIN_PERMISSION);
        boolean canReturn = isReturnEligible(source);
        if (!isAdmin && !canReturn) {
            source.sendMessage(Component.text("ChunkVisa commands are not available for your current session.", NamedTextColor.GRAY));
            return;
        }
        source.sendMessage(Component.text("=== ChunkVisa Commands ===", NamedTextColor.GOLD));
        if (canReturn) {
            source.sendMessage(Component.text(" /cvisa return - Return to your originating hub", NamedTextColor.WHITE));
        }
        if (isAdmin) {
            source.sendMessage(Component.text(" /cvisa status - Show verifier status and issuer quotas", NamedTextColor.WHITE));
            source.sendMessage(Component.text(" /cvisa visitors - List active federated visitors", NamedTextColor.WHITE));
            source.sendMessage(Component.text(" /cvisa groups - List configured server groups", NamedTextColor.WHITE));
            source.sendMessage(Component.text(" /cvisa keygen [--force] - Generate an Ed25519 keypair", NamedTextColor.WHITE));
            source.sendMessage(Component.text(" /cvisa reload - Reload config.yml and i18n messages", NamedTextColor.WHITE));
        }
    }

    private boolean requireAdmin(CommandSource source) {
        if (source.hasPermission(ADMIN_PERMISSION)) {
            return true;
        }
        source.sendMessage(Component.text("You do not have permission to run this command.", NamedTextColor.RED));
        return false;
    }

    private boolean isReturnEligible(CommandSource source) {
        if (!(source instanceof Player player)) {
            return false;
        }
        Optional<VelocityVisaPlugin.VerifiedVisaSession> sessionOpt = plugin.activeSession(player.getUniqueId());
        if (sessionOpt.isEmpty()) {
            return false;
        }
        VelocityVisaPlugin.VerifiedVisaSession session = sessionOpt.get();
        IssuerTrustSpec issuer = session.issuer();
        return session.ticket().isReturnRequested() && issuer.allowReturn() && !issuer.returnEndpoint().isBlank();
    }

    private record HostAndPort(String host, int port) {
    }

    private static HostAndPort parseEndpoint(String endpoint) {
        if (endpoint == null) {
            return null;
        }
        String trimmed = endpoint.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        String host;
        int port = DEFAULT_MINECRAFT_PORT;

        if (trimmed.startsWith("[")) {
            int closeBracket = trimmed.indexOf(']');
            if (closeBracket <= 1) {
                return null;
            }
            host = trimmed.substring(1, closeBracket);
            if (closeBracket + 1 < trimmed.length()) {
                if (trimmed.charAt(closeBracket + 1) != ':') {
                    return null;
                }
                port = parsePort(trimmed.substring(closeBracket + 2));
                if (port < 1) {
                    return null;
                }
            }
        } else {
            int firstColon = trimmed.indexOf(':');
            int lastColon = trimmed.lastIndexOf(':');
            if (firstColon > 0 && firstColon == lastColon) {
                host = trimmed.substring(0, firstColon);
                port = parsePort(trimmed.substring(firstColon + 1));
                if (port < 1) {
                    return null;
                }
            } else if (firstColon < 0) {
                host = trimmed;
            } else {
                // Unbracketed IPv6 literal without port
                host = trimmed;
            }
        }

        String normalizedHost = IdentityIsolator.normalizeVirtualHost(host);
        if (normalizedHost.isBlank()) {
            return null;
        }
        return new HostAndPort(normalizedHost, port);
    }

    private static int parsePort(String raw) {
        try {
            int p = Integer.parseInt(raw.trim());
            return (p >= 1 && p <= 65535) ? p : -1;
        } catch (NumberFormatException ex) {
            return -1;
        }
    }
}
