package com.mrgratitudemc.chunkvisa.paper;

import com.mrgratitudemc.chunkvisa.core.TicketWireCodec;
import com.mrgratitudemc.chunkvisa.spi.IpBindingMode;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Logger;
import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.FileConfiguration;

/**
 * Immutable configuration snapshot for the ChunkVisa Paper plugin.
 */
public final class PaperVisaConfig {

    public static final int DEFAULT_COOLDOWN_SECONDS = 10;
    public static final int DEFAULT_JAVA_PORT = 25565;
    public static final int DEFAULT_BEDROCK_PORT = 19132;

    public enum PluginMode {
        ISSUER,
        RECEIVER,
        DUAL;

        public static PluginMode parse(String raw, PluginMode fallback) {
            if (raw == null || raw.isBlank()) {
                return fallback;
            }
            try {
                return PluginMode.valueOf(raw.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ex) {
                return fallback;
            }
        }
    }

    public record TargetSpec(
            String alias,
            String targetAud,
            String host,
            int port,
            String group,
            String permission,
            int cooldownSeconds,
            List<String> allowedPlayerGroups,
            String badgeId,
            List<String> groupTags,
            IpBindingMode ipBinding,
            boolean allowReturn,
            String bedrockHost,
            int bedrockPort,
            boolean enabled
    ) {
        public TargetSpec {
            alias = alias == null ? "" : alias.trim().toLowerCase(Locale.ROOT);
            targetAud = targetAud == null ? "" : targetAud.trim();
            host = host == null ? "" : host.trim();
            group = group == null ? "" : group.trim();
            permission = permission == null ? "" : permission.trim();
            cooldownSeconds = Math.max(0, cooldownSeconds);
            allowedPlayerGroups = allowedPlayerGroups == null ? List.of() : List.copyOf(allowedPlayerGroups);
            badgeId = badgeId == null ? "" : badgeId;
            groupTags = groupTags == null ? List.of() : List.copyOf(groupTags);
            ipBinding = ipBinding == null ? IpBindingMode.NONE : ipBinding;
            bedrockHost = bedrockHost == null ? "" : bedrockHost.trim();
        }
    }

    public record ReceiverCompanionConfig(
            boolean enabled,
            String federatedPrefix,
            boolean autoDeopUnexpectedFederatedVisitors,
            Set<String> explicitFederatedAdmins,
            boolean checkEnforceSecureProfile
    ) {
        public ReceiverCompanionConfig {
            federatedPrefix = federatedPrefix == null ? "" : federatedPrefix;
            explicitFederatedAdmins = explicitFederatedAdmins == null
                    ? Set.of()
                    : Collections.unmodifiableSet(new LinkedHashSet<>(explicitFederatedAdmins));
        }
    }

    private final PluginMode mode;
    private final String issuerId;
    private final String locale;
    private final int ticketTtlSeconds;
    private final String privateKeyFile;
    private final String publicKeyFile;
    private final boolean autoGenerateKeys;
    private final Map<String, List<String>> groups;
    private final Map<String, TargetSpec> targets;
    private final ReceiverCompanionConfig receiverCompanion;

    public PaperVisaConfig(
            PluginMode mode,
            String issuerId,
            String locale,
            int ticketTtlSeconds,
            String privateKeyFile,
            String publicKeyFile,
            boolean autoGenerateKeys,
            Map<String, List<String>> groups,
            Map<String, TargetSpec> targets,
            ReceiverCompanionConfig receiverCompanion
    ) {
        this.mode = mode;
        this.issuerId = issuerId;
        this.locale = locale;
        this.ticketTtlSeconds = ticketTtlSeconds;
        this.privateKeyFile = privateKeyFile;
        this.publicKeyFile = publicKeyFile;
        this.autoGenerateKeys = autoGenerateKeys;
        this.groups = Collections.unmodifiableMap(new LinkedHashMap<>(groups));
        this.targets = Collections.unmodifiableMap(new LinkedHashMap<>(targets));
        this.receiverCompanion = receiverCompanion;
    }

    public static PaperVisaConfig load(FileConfiguration cfg, Logger logger) {
        PluginMode mode = PluginMode.parse(cfg.getString("mode", "ISSUER"), PluginMode.ISSUER);

        String issuerId = cfg.getString("issuer-id", "hub-main").trim();
        if (issuerId.isEmpty() || !TicketWireCodec.isValidIssuerOrAudId(issuerId)) {
            logger.warning("Invalid issuer-id '" + issuerId + "', falling back to 'hub-main'.");
            issuerId = "hub-main";
        }

        String locale = cfg.getString("locale", "en_US").trim();
        if (locale.isEmpty()) {
            locale = "en_US";
        }

        int rawTtl = cfg.getInt("ticket-ttl-seconds", TicketWireCodec.DEFAULT_TTL_SECONDS);
        int ttl = Math.max(1, Math.min(TicketWireCodec.MAX_TTL_SECONDS, rawTtl));
        if (rawTtl != ttl) {
            logger.warning("ticket-ttl-seconds=" + rawTtl + " was clamped to " + ttl
                    + " (allowed range 1.." + TicketWireCodec.MAX_TTL_SECONDS + ").");
        }

        String privateKeyFile = cfg.getString("private-key-file", "keys/issuer_ed25519.key").trim();
        if (privateKeyFile.isEmpty()) {
            privateKeyFile = "keys/issuer_ed25519.key";
        }

        String publicKeyFile = cfg.getString("public-key-file", "keys/issuer_ed25519.pub").trim();
        if (publicKeyFile.isEmpty()) {
            publicKeyFile = "keys/issuer_ed25519.pub";
        }

        boolean autoGenerateKeys = cfg.getBoolean("auto-generate-keys", true);

        Map<String, List<String>> parsedGroups = new LinkedHashMap<>();
        ConfigurationSection groupsSec = cfg.getConfigurationSection("groups");
        if (groupsSec != null) {
            for (String groupKey : groupsSec.getKeys(false)) {
                String normalizedGroup = groupKey.trim().toLowerCase(Locale.ROOT);
                if (normalizedGroup.isEmpty()) {
                    continue;
                }
                List<String> rawMembers = groupsSec.getStringList(groupKey);
                List<String> members = new ArrayList<>();
                for (String member : rawMembers) {
                    if (member != null && !member.isBlank()) {
                        members.add(member.trim().toLowerCase(Locale.ROOT));
                    }
                }
                parsedGroups.put(normalizedGroup, List.copyOf(members));
            }
        }

        Map<String, TargetSpec> parsedTargets = new LinkedHashMap<>();
        ConfigurationSection targetsSec = cfg.getConfigurationSection("targets");
        if (targetsSec != null) {
            for (String rawAlias : targetsSec.getKeys(false)) {
                ConfigurationSection entry = targetsSec.getConfigurationSection(rawAlias);
                if (entry == null) {
                    continue;
                }
                String alias = rawAlias.trim().toLowerCase(Locale.ROOT);
                String targetAud = entry.getString("target-aud", alias).trim();
                String host = entry.getString("host", "").trim();
                int port = entry.getInt("port", DEFAULT_JAVA_PORT);
                if (host.isEmpty() || port < 1 || port > 65535) {
                    logger.warning("Skipping target '" + alias + "': invalid host or port ("
                            + host + ":" + port + ").");
                    continue;
                }
                if (targetAud.isEmpty() || !TicketWireCodec.isValidIssuerOrAudId(targetAud)) {
                    logger.warning("Skipping target '" + alias + "': invalid target-aud '" + targetAud + "'.");
                    continue;
                }

                String group = entry.getString("group", "").trim().toLowerCase(Locale.ROOT);
                String permission = entry.getString("permission", "").trim();
                int cooldownSeconds = Math.max(0, entry.getInt("cooldown-seconds", DEFAULT_COOLDOWN_SECONDS));

                List<String> allowedPlayerGroups = new ArrayList<>();
                for (String pg : entry.getStringList("allowed-player-groups")) {
                    if (pg != null && !pg.isBlank()) {
                        allowedPlayerGroups.add(pg.trim().toLowerCase(Locale.ROOT));
                    }
                }

                String rawBadge = entry.getString("badge-id", "").trim();
                String sanitizedBadge = PaperReceiverGuard.sanitizeBadgeId(rawBadge);
                if (!rawBadge.isEmpty() && sanitizedBadge.isEmpty()) {
                    logger.warning("Target '" + alias + "' has invalid badge-id '" + rawBadge
                            + "' (must match ^[a-z0-9_-]{1,16}$). Cleared.");
                }

                List<String> safeGroupTags = new ArrayList<>();
                for (String tag : entry.getStringList("group-tags")) {
                    if (tag == null || tag.isBlank()) {
                        continue;
                    }
                    if (safeGroupTags.size() >= 8) {
                        logger.warning("Target '" + alias + "' exceeded max 8 group-tags; truncating extras.");
                        break;
                    }
                    String trimmed = tag.trim();
                    if (TicketWireCodec.isValidSafeIdentifier(trimmed)) {
                        safeGroupTags.add(trimmed);
                    } else {
                        logger.warning("Target '" + alias + "' skipped unsafe group-tag '" + trimmed + "'.");
                    }
                }

                IpBindingMode ipBinding = IpBindingMode.parse(
                        entry.getString("ip-binding", "NONE"),
                        IpBindingMode.NONE
                );
                boolean allowReturn = entry.getBoolean("allow-return", false);
                String bedrockHost = entry.getString("bedrock-host", "").trim();
                int bedrockPort = entry.getInt("bedrock-port", DEFAULT_BEDROCK_PORT);
                if (bedrockPort < 1 || bedrockPort > 65535) {
                    bedrockPort = DEFAULT_BEDROCK_PORT;
                }
                boolean enabled = entry.getBoolean("enabled", true);

                parsedTargets.put(alias, new TargetSpec(
                        alias,
                        targetAud,
                        host,
                        port,
                        group,
                        permission,
                        cooldownSeconds,
                        allowedPlayerGroups,
                        sanitizedBadge,
                        safeGroupTags,
                        ipBinding,
                        allowReturn,
                        bedrockHost,
                        bedrockPort,
                        enabled
                ));
            }
        }

        boolean defaultReceiverEnabled = mode == PluginMode.RECEIVER || mode == PluginMode.DUAL;
        ConfigurationSection rcSec = cfg.getConfigurationSection("receiver-companion");
        boolean rcEnabled = rcSec == null
                ? defaultReceiverEnabled
                : rcSec.getBoolean("enabled", defaultReceiverEnabled);
        String rawFederatedPrefix = rcSec == null
                ? "~"
                : rcSec.getString("federated-prefix", "~");
        String federatedPrefix = rawFederatedPrefix == null ? "" : rawFederatedPrefix.trim();
        boolean autoDeop = rcSec == null
                || rcSec.getBoolean("auto-deop-unexpected-federated-visitors", true);
        boolean checkSecureProfile = rcSec == null
                || rcSec.getBoolean("check-enforce-secure-profile", true);

        Set<String> explicitAdmins = new LinkedHashSet<>();
        if (rcSec != null) {
            for (String adminEntry : rcSec.getStringList("explicit-federated-admins")) {
                if (adminEntry != null && !adminEntry.isBlank()) {
                    explicitAdmins.add(adminEntry.trim().toLowerCase(Locale.ROOT));
                }
            }
        }

        ReceiverCompanionConfig receiverCompanion = new ReceiverCompanionConfig(
                rcEnabled,
                federatedPrefix,
                autoDeop,
                explicitAdmins,
                checkSecureProfile
        );

        return new PaperVisaConfig(
                mode,
                issuerId,
                locale,
                ttl,
                privateKeyFile,
                publicKeyFile,
                autoGenerateKeys,
                parsedGroups,
                parsedTargets,
                receiverCompanion
        );
    }

    public PluginMode mode() {
        return mode;
    }

    public boolean isIssuerEnabled() {
        return mode == PluginMode.ISSUER || mode == PluginMode.DUAL;
    }

    public boolean isReceiverEnabled() {
        return receiverCompanion.enabled();
    }

    public String issuerId() {
        return issuerId;
    }

    public String locale() {
        return locale;
    }

    public int ticketTtlSeconds() {
        return ticketTtlSeconds;
    }

    public String privateKeyFile() {
        return privateKeyFile;
    }

    public String publicKeyFile() {
        return publicKeyFile;
    }

    public boolean autoGenerateKeys() {
        return autoGenerateKeys;
    }

    public Map<String, List<String>> groups() {
        return groups;
    }

    /**
     * Returns all group names combining explicit {@code groups:} keys and implicit non-blank
     * {@link TargetSpec#group()} values from enabled targets.
     */
    public Set<String> allGroupNames() {
        Set<String> names = new LinkedHashSet<>(groups.keySet());
        for (TargetSpec spec : targets.values()) {
            if (spec.enabled() && !spec.group().isEmpty()) {
                names.add(spec.group());
            }
        }
        return Collections.unmodifiableSet(names);
    }

    public Map<String, TargetSpec> targets() {
        return targets;
    }

    public ReceiverCompanionConfig receiverCompanion() {
        return receiverCompanion;
    }

    public Optional<TargetSpec> findTarget(String alias) {
        if (alias == null || alias.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(targets.get(alias.trim().toLowerCase(Locale.ROOT)));
    }

    public List<TargetSpec> findEnabledTargetsInGroup(String groupName) {
        if (groupName == null || groupName.isBlank()) {
            return List.of();
        }
        String key = groupName.trim().toLowerCase(Locale.ROOT);
        List<TargetSpec> resolved = new ArrayList<>();
        List<String> declared = groups.get(key);
        if (declared != null) {
            for (String alias : declared) {
                TargetSpec spec = targets.get(alias);
                if (spec != null && spec.enabled()) {
                    resolved.add(spec);
                }
            }
        }
        if (resolved.isEmpty()) {
            for (TargetSpec spec : targets.values()) {
                if (spec.enabled() && key.equals(spec.group())) {
                    resolved.add(spec);
                }
            }
        }
        return resolved;
    }
}
