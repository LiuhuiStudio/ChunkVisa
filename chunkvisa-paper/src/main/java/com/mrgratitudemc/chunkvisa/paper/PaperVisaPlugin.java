package com.mrgratitudemc.chunkvisa.paper;

import com.mrgratitudemc.chunkvisa.core.Ed25519KeySupport;
import com.mrgratitudemc.chunkvisa.core.I18nBundle;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.logging.Level;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.PluginCommand;
import org.bukkit.command.TabCompleter;
import org.bukkit.entity.Player;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Main entrypoint for the ChunkVisa Paper Issuer and Receiver Companion plugin.
 */
public final class PaperVisaPlugin extends JavaPlugin implements CommandExecutor, TabCompleter {

    private static final String PERM_GO = "chunkvisa.go";
    private static final String PERM_ADMIN = "chunkvisa.admin";

    private final MiniMessage miniMessage = MiniMessage.miniMessage();

    private volatile PaperVisaConfig visaConfig;
    private volatile I18nBundle i18n;
    private volatile KeyPair issuerKeyPair;

    private PaperVisaIssuer issuer;
    private PaperReceiverGuard receiverGuard;

    @Override
    public void onEnable() {
        saveDefaultConfig();
        extractDefaultLanguageFiles();
        loadRuntimeState();

        this.issuer = new PaperVisaIssuer(this, this.visaConfig, this.issuerKeyPair, this.i18n);
        this.receiverGuard = new PaperReceiverGuard(getLogger(), this.visaConfig, this.i18n);

        Bukkit.getPluginManager().registerEvents(this.issuer, this);
        Bukkit.getPluginManager().registerEvents(this.receiverGuard, this);

        PluginCommand cmd = getCommand("chunkvisa");
        if (cmd != null) {
            cmd.setExecutor(this);
            cmd.setTabCompleter(this);
        } else {
            getLogger().severe("Command 'chunkvisa' is missing from plugin.yml.");
        }

        this.receiverGuard.runStartupDiagnostics(Path.of("").toAbsolutePath());
        logStartupBanner();
    }

    @Override
    public void onDisable() {
        getLogger().info("ChunkVisa Paper plugin disabled.");
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (args.length == 0) {
            sendUsage(sender);
            return true;
        }
        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "go" -> handleGo(sender, args);
            case "send" -> handleSend(sender, args);
            case "groups" -> handleGroups(sender);
            case "keygen" -> handleKeygen(sender, args);
            case "status" -> handleStatus(sender);
            case "reload" -> handleReload(sender);
            default -> sendUsage(sender);
        }
        return true;
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (args.length == 1) {
            List<String> subs = new ArrayList<>();
            if (sender.hasPermission(PERM_GO)) {
                subs.add("go");
                subs.add("groups");
            }
            if (sender.hasPermission(PERM_ADMIN)) {
                subs.add("send");
                subs.add("keygen");
                subs.add("status");
                subs.add("reload");
            }
            return filterPrefix(subs, args[0]);
        }

        String sub = args[0].toLowerCase(Locale.ROOT);
        if ("go".equals(sub) && args.length == 2 && sender.hasPermission(PERM_GO)) {
            return filterPrefix(collectAccessibleDestinations(sender), args[1]);
        }
        if ("send".equals(sub) && sender.hasPermission(PERM_ADMIN)) {
            if (args.length == 2) {
                List<String> names = new ArrayList<>();
                for (Player online : Bukkit.getOnlinePlayers()) {
                    names.add(online.getName());
                }
                return filterPrefix(names, args[1]);
            }
            if (args.length == 3) {
                return filterPrefix(collectAllDestinations(), args[2]);
            }
        }
        if ("keygen".equals(sub) && args.length == 2 && sender.hasPermission(PERM_ADMIN)) {
            return filterPrefix(List.of("--force"), args[1]);
        }
        return List.of();
    }

    private void handleGo(CommandSender sender, String[] args) {
        if (!sender.hasPermission(PERM_GO)) {
            sendLocalized(sender, "common.no-permission", Map.of());
            return;
        }
        if (!(sender instanceof Player player)) {
            sendLocalized(sender, "common.player-only", Map.of());
            return;
        }
        if (args.length < 2) {
            sendLocalized(sender, "common.usage-go", Map.of());
            return;
        }
        this.issuer.issueAndTransfer(player, args[1], false);
    }

    private void handleSend(CommandSender sender, String[] args) {
        if (!sender.hasPermission(PERM_ADMIN)) {
            sendLocalized(sender, "common.no-permission", Map.of());
            return;
        }
        if (args.length < 3) {
            sendLocalized(sender, "common.usage-send", Map.of());
            return;
        }
        Player targetPlayer = Bukkit.getPlayerExact(args[1]);
        if (targetPlayer == null) {
            sendLocalized(sender, "common.player-not-found",
                    Map.of("player", PaperVisaIssuer.escapeMiniMessage(args[1])));
            return;
        }
        boolean selfSend = sender.equals(targetPlayer);
        PaperVisaIssuer.IssueResult result = this.issuer.issueAndTransfer(
                targetPlayer,
                args[2],
                true,
                selfSend
        );
        if (result == PaperVisaIssuer.IssueResult.DISPATCHED) {
            sendLocalized(sender, "issuer.send-dispatched", Map.of(
                    "player", PaperVisaIssuer.escapeMiniMessage(targetPlayer.getName()),
                    "target", PaperVisaIssuer.escapeMiniMessage(args[2])
            ));
        } else if (!selfSend) {
            String playerName = PaperVisaIssuer.escapeMiniMessage(targetPlayer.getName());
            String targetLabel = PaperVisaIssuer.escapeMiniMessage(args[2]);
            switch (result) {
                case DENIED_ISSUER_DISABLED -> sendLocalized(sender, "issuer.disabled", Map.of());
                case DENIED_KEY_MISSING -> sendLocalized(sender, "issuer.key-missing", Map.of());
                case DENIED_TARGET_NOT_FOUND -> sendLocalized(sender, "issuer.target-not-found",
                        Map.of("target", targetLabel));
                case DENIED_BEDROCK_UNSUPPORTED -> sendLocalized(sender, "issuer.send-failed-bedrock", Map.of(
                        "player", playerName,
                        "target", targetLabel
                ));
                case DENIED_PROTOCOL_TOO_OLD -> sendLocalized(sender, "issuer.send-failed-protocol", Map.of(
                        "player", playerName,
                        "target", targetLabel
                ));
                case DENIED_PERMISSION, DENIED_GROUP_WHITELIST -> sendLocalized(sender, "issuer.send-failed-permission", Map.of(
                        "player", playerName,
                        "target", targetLabel
                ));
                case DENIED_COOLDOWN -> sendLocalized(sender, "issuer.send-failed-cooldown", Map.of(
                        "player", playerName,
                        "target", targetLabel
                ));
                case DENIED_INTERNAL_ERROR -> sendLocalized(sender, "issuer.internal-error", Map.of());
                case DISPATCHED -> { }
            }
        }
    }

    private void handleGroups(CommandSender sender) {
        if (!sender.hasPermission(PERM_GO)) {
            sendLocalized(sender, "common.no-permission", Map.of());
            return;
        }
        PaperVisaConfig cfg = this.visaConfig;
        boolean adminView = !(sender instanceof Player) || sender.hasPermission(PERM_ADMIN);

        List<PaperVisaConfig.TargetSpec> visibleTargets = new ArrayList<>();
        for (PaperVisaConfig.TargetSpec spec : cfg.targets().values()) {
            if (!spec.enabled()) {
                continue;
            }
            if (adminView || this.issuer.canPlayerAccessTarget((Player) sender, spec)) {
                visibleTargets.add(spec);
            }
        }

        if (visibleTargets.isEmpty()) {
            sendLocalized(sender, "issuer.groups-empty", Map.of());
            return;
        }

        Map<String, List<String>> accessibleGroups = new LinkedHashMap<>();
        for (String groupName : cfg.allGroupNames()) {
            List<String> accessible = new ArrayList<>();
            for (PaperVisaConfig.TargetSpec spec : cfg.findEnabledTargetsInGroup(groupName)) {
                if (adminView || this.issuer.canPlayerAccessTarget((Player) sender, spec)) {
                    accessible.add(spec.alias());
                }
            }
            if (!accessible.isEmpty()) {
                accessibleGroups.put(groupName, accessible);
            }
        }

        if (!accessibleGroups.isEmpty()) {
            sendLocalized(sender, "issuer.groups-header",
                    Map.of("count", String.valueOf(accessibleGroups.size())));
            for (Map.Entry<String, List<String>> entry : accessibleGroups.entrySet()) {
                sendLocalized(sender, "issuer.groups-entry", Map.of(
                        "group", PaperVisaIssuer.escapeMiniMessage(entry.getKey()),
                        "targets", PaperVisaIssuer.escapeMiniMessage(String.join(", ", entry.getValue()))
                ));
            }
        }

        sendLocalized(sender, "issuer.targets-header",
                Map.of("count", String.valueOf(visibleTargets.size())));
        for (PaperVisaConfig.TargetSpec spec : visibleTargets) {
            String groupLabel = spec.group().isEmpty() ? "-" : spec.group();
            sendLocalized(sender, "issuer.targets-entry", Map.of(
                    "alias", PaperVisaIssuer.escapeMiniMessage(spec.alias()),
                    "group", PaperVisaIssuer.escapeMiniMessage(groupLabel),
                    "aud", PaperVisaIssuer.escapeMiniMessage(spec.targetAud())
            ));
        }
    }

    private void handleKeygen(CommandSender sender, String[] args) {
        if (!sender.hasPermission(PERM_ADMIN)) {
            sendLocalized(sender, "common.no-permission", Map.of());
            return;
        }
        boolean force = args.length >= 2 && "--force".equalsIgnoreCase(args[1]);
        Path privatePath = resolveDataPath(this.visaConfig.privateKeyFile());
        Path publicPath = resolveDataPath(this.visaConfig.publicKeyFile());

        if (!force && (Files.exists(privatePath) || Files.exists(publicPath))) {
            sendLocalized(sender, "issuer.keygen-exists",
                    Map.of("path", PaperVisaIssuer.escapeMiniMessage(privatePath.toString())));
            return;
        }

        try {
            KeyPair generated = generateAndPersistKeys(privatePath, publicPath);
            this.issuerKeyPair = generated;
            this.issuer.updateRuntime(this.visaConfig, this.issuerKeyPair, this.i18n);

            byte[] kidBytes = Ed25519KeySupport.computeKid(generated.getPublic());
            String kidHex = Ed25519KeySupport.toHex(kidBytes);
            String pubBase64 = Ed25519KeySupport.encodePublicKeyBase64(generated.getPublic());

            sendLocalized(sender, "issuer.keygen-success", Map.of("kid", kidHex));
            String snippet = buildVelocityTrustSnippet(this.visaConfig.issuerId(), kidHex, pubBase64);
            sender.sendMessage(Component.text(snippet));
            getLogger().info("Generated new Ed25519 issuer keypair (kid=" + kidHex + ").\n" + snippet);
        } catch (Exception ex) {
            getLogger().log(Level.SEVERE, "Failed to generate Ed25519 keypair", ex);
            sendLocalized(sender, "issuer.keygen-failed",
                    Map.of("error", PaperVisaIssuer.escapeMiniMessage(String.valueOf(ex.getMessage()))));
        }
    }

    private void handleStatus(CommandSender sender) {
        if (!sender.hasPermission(PERM_ADMIN)) {
            sendLocalized(sender, "common.no-permission", Map.of());
            return;
        }
        PaperVisaConfig cfg = this.visaConfig;
        KeyPair kp = this.issuerKeyPair;

        sendLocalized(sender, "issuer.status-header", Map.of());
        sendLocalized(sender, "issuer.status-mode", Map.of("mode", cfg.mode().name()));
        sendLocalized(sender, "issuer.status-issuer", Map.of(
                "issuer_id", PaperVisaIssuer.escapeMiniMessage(cfg.issuerId()),
                "ttl", String.valueOf(cfg.ticketTtlSeconds())
        ));
        if (kp != null) {
            String kidHex = Ed25519KeySupport.toHex(Ed25519KeySupport.computeKid(kp.getPublic()));
            sendLocalized(sender, "issuer.status-key", Map.of("kid", kidHex));
        } else {
            sendLocalized(sender, "issuer.status-key-missing", Map.of());
        }
        sendLocalized(sender, "issuer.status-routes", Map.of(
                "targets", String.valueOf(cfg.targets().size()),
                "groups", String.valueOf(cfg.groups().size())
        ));
        sendLocalized(sender, "issuer.status-receiver", Map.of(
                "enabled", String.valueOf(cfg.receiverCompanion().enabled()),
                "prefix", PaperVisaIssuer.escapeMiniMessage(cfg.receiverCompanion().federatedPrefix())
        ));
    }

    private void handleReload(CommandSender sender) {
        if (!sender.hasPermission(PERM_ADMIN)) {
            sendLocalized(sender, "common.no-permission", Map.of());
            return;
        }
        reloadConfig();
        loadRuntimeState();
        this.issuer.updateRuntime(this.visaConfig, this.issuerKeyPair, this.i18n);
        this.receiverGuard.updateRuntime(this.visaConfig, this.i18n);
        this.receiverGuard.runStartupDiagnostics(Path.of("").toAbsolutePath());
        sendLocalized(sender, "common.reloaded", Map.of());
    }

    private void extractDefaultLanguageFiles() {
        try {
            I18nBundle.extractBundledLanguages(getDataFolder().toPath(), getClassLoader());
        } catch (IOException ex) {
            getLogger().warning("Could not extract default lang/*.yml files: " + ex.getMessage());
        }
    }

    private void loadRuntimeState() {
        this.visaConfig = PaperVisaConfig.load(getConfig(), getLogger());
        I18nBundle bundle = new I18nBundle(getDataFolder().toPath(), this.visaConfig.locale(), getClassLoader());
        bundle.load();
        this.i18n = bundle;

        if (this.visaConfig.isIssuerEnabled()) {
            this.issuerKeyPair = loadOrGenerateKeys(this.visaConfig);
        } else {
            this.issuerKeyPair = null;
        }
    }

    private KeyPair loadOrGenerateKeys(PaperVisaConfig cfg) {
        Path privatePath = resolveDataPath(cfg.privateKeyFile());
        Path publicPath = resolveDataPath(cfg.publicKeyFile());

        boolean privateExists = Files.exists(privatePath);
        boolean publicExists = Files.exists(publicPath);

        if (privateExists && publicExists) {
            try {
                String privB64 = Files.readString(privatePath, StandardCharsets.UTF_8).trim();
                String pubB64 = Files.readString(publicPath, StandardCharsets.UTF_8).trim();
                PrivateKey privateKey = Ed25519KeySupport.decodePrivateKeyBase64(privB64);
                PublicKey publicKey = Ed25519KeySupport.decodePublicKeyBase64(pubB64);
                return new KeyPair(publicKey, privateKey);
            } catch (Exception ex) {
                getLogger().log(Level.SEVERE, "Failed to load Ed25519 keypair from " + privatePath, ex);
                return null;
            }
        }

        if (privateExists != publicExists) {
            String present = privateExists ? privatePath.toString() : publicPath.toString();
            String missing = privateExists ? publicPath.toString() : privatePath.toString();
            getLogger().severe("Incomplete Ed25519 keypair detected: found '" + present
                    + "' but missing '" + missing + "'. Refusing to overwrite existing key material. "
                    + "Restore the missing file or explicitly run '/cvisa keygen --force' to rotate keys.");
            return null;
        }

        if (cfg.autoGenerateKeys()) {
            try {
                KeyPair generated = generateAndPersistKeys(privatePath, publicPath);
                String kidHex = Ed25519KeySupport.toHex(Ed25519KeySupport.computeKid(generated.getPublic()));
                String pubBase64 = Ed25519KeySupport.encodePublicKeyBase64(generated.getPublic());
                getLogger().info("Auto-generated Ed25519 issuer keypair on first boot (kid=" + kidHex + ").");
                getLogger().info("Paste into Velocity verifier config.yml:\n"
                        + buildVelocityTrustSnippet(cfg.issuerId(), kidHex, pubBase64));
                return generated;
            } catch (Exception ex) {
                getLogger().log(Level.SEVERE, "Failed to auto-generate Ed25519 keypair", ex);
                return null;
            }
        }

        getLogger().warning("Issuer keypair not found and auto-generate-keys is false. Run /cvisa keygen.");
        return null;
    }

    private KeyPair generateAndPersistKeys(Path privatePath, Path publicPath) throws IOException {
        KeyPair keyPair = Ed25519KeySupport.generateKeyPair();
        String privB64 = Ed25519KeySupport.encodePrivateKeyBase64(keyPair.getPrivate());
        String pubB64 = Ed25519KeySupport.encodePublicKeyBase64(keyPair.getPublic());

        if (privatePath.getParent() != null) {
            Files.createDirectories(privatePath.getParent());
        }
        if (publicPath.getParent() != null) {
            Files.createDirectories(publicPath.getParent());
        }

        Files.writeString(privatePath, privB64 + System.lineSeparator(), StandardCharsets.UTF_8);
        restrictPrivateKeyPermissions(privatePath);
        Files.writeString(publicPath, pubB64 + System.lineSeparator(), StandardCharsets.UTF_8);
        return keyPair;
    }

    private void restrictPrivateKeyPermissions(Path privatePath) {
        try {
            Set<PosixFilePermission> ownerOnly = EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE
            );
            Files.setPosixFilePermissions(privatePath, ownerOnly);
        } catch (UnsupportedOperationException ignored) {
            java.io.File file = privatePath.toFile();
            file.setReadable(false, false);
            file.setWritable(false, false);
            file.setExecutable(false, false);
            file.setReadable(true, true);
            file.setWritable(true, true);
        } catch (IOException ex) {
            getLogger().warning("Could not apply owner-only permissions to " + privatePath + ": "
                    + ex.getMessage());
        }
    }

    private Path resolveDataPath(String configuredPath) {
        Path candidate = Path.of(configuredPath);
        if (candidate.isAbsolute()) {
            return candidate;
        }
        return getDataFolder().toPath().resolve(candidate).normalize();
    }

    private String buildVelocityTrustSnippet(String issuerId, String kidHex, String pubBase64) {
        return "# Copy into partner Velocity ChunkVisa config.yml under issuers:\n"
                + "issuers:\n"
                + "  " + issuerId + ":\n"
                + "    # kid: " + kidHex + "\n"
                + "    public-key-ed25519: \"" + pubBase64 + "\"\n"
                + "    trust-tier: ALLY\n"
                + "    upstream-session-policy: MOJANG_STRICT\n"
                + "    operator-eula-compliance-confirmed: false\n";
    }

    private void logStartupBanner() {
        PaperVisaConfig cfg = this.visaConfig;
        String kidSummary = this.issuerKeyPair == null
                ? "none"
                : Ed25519KeySupport.toHex(Ed25519KeySupport.computeKid(this.issuerKeyPair.getPublic()));
        getLogger().info("ChunkVisa Core v1.0.0 enabled [mode=" + cfg.mode()
                + ", issuerId=" + cfg.issuerId()
                + ", locale=" + this.i18n.activeLocale()
                + ", kid=" + kidSummary
                + ", targets=" + cfg.targets().size()
                + ", groups=" + cfg.groups().size()
                + ", receiverCompanion=" + cfg.receiverCompanion().enabled() + "]");
    }

    private void sendUsage(CommandSender sender) {
        String usage = sender.hasPermission(PERM_ADMIN)
                ? "/cvisa <go|groups|send|keygen|status|reload>"
                : "/cvisa <go|groups>";
        sendLocalized(sender, "common.unknown-subcommand",
                Map.of("usage", PaperVisaIssuer.escapeMiniMessage(usage)));
    }

    private void sendLocalized(CommandSender sender, String key, Map<String, String> params) {
        I18nBundle bundle = this.i18n;
        String prefix = bundle.get("prefix");
        String body = params.isEmpty() ? bundle.get(key) : bundle.get(key, params);
        sender.sendMessage(miniMessage.deserialize(prefix + body));
    }

    private List<String> collectAccessibleDestinations(CommandSender sender) {
        Set<String> out = new LinkedHashSet<>();
        PaperVisaConfig cfg = this.visaConfig;
        boolean adminView = !(sender instanceof Player) || sender.hasPermission(PERM_ADMIN);

        for (PaperVisaConfig.TargetSpec spec : cfg.targets().values()) {
            if (spec.enabled() && (adminView || this.issuer.canPlayerAccessTarget((Player) sender, spec))) {
                out.add(spec.alias());
            }
        }
        for (String groupName : cfg.allGroupNames()) {
            for (PaperVisaConfig.TargetSpec spec : cfg.findEnabledTargetsInGroup(groupName)) {
                if (adminView || this.issuer.canPlayerAccessTarget((Player) sender, spec)) {
                    out.add(groupName);
                    break;
                }
            }
        }
        return new ArrayList<>(out);
    }

    private List<String> collectAllDestinations() {
        Set<String> out = new LinkedHashSet<>();
        PaperVisaConfig cfg = this.visaConfig;
        for (PaperVisaConfig.TargetSpec spec : cfg.targets().values()) {
            if (spec.enabled()) {
                out.add(spec.alias());
            }
        }
        for (String groupName : cfg.allGroupNames()) {
            if (!cfg.findEnabledTargetsInGroup(groupName).isEmpty()) {
                out.add(groupName);
            }
        }
        return new ArrayList<>(out);
    }

    private static List<String> filterPrefix(List<String> candidates, String input) {
        String lower = input == null ? "" : input.toLowerCase(Locale.ROOT);
        List<String> matched = new ArrayList<>();
        for (String c : candidates) {
            if (c.toLowerCase(Locale.ROOT).startsWith(lower)) {
                matched.add(c);
            }
        }
        return matched;
    }
}
