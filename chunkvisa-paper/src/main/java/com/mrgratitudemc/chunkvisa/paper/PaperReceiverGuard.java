package com.mrgratitudemc.chunkvisa.paper;

import com.mrgratitudemc.chunkvisa.core.I18nBundle;
import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerJoinEvent;

/**
 * Thin receiver-side safety companion for Paper backends behind a ChunkVisa Velocity verifier.
 *
 * <p>Provides read-only {@code server.properties} diagnostics, OP-escalation sandboxing for
 * prefixed federated visitors, and strict badge identifier sanitization.
 */
public final class PaperReceiverGuard implements Listener {

    private static final Pattern SAFE_BADGE_PATTERN = Pattern.compile("^[a-z0-9_-]{1,16}$");

    private final Logger logger;
    private volatile PaperVisaConfig config;
    private volatile I18nBundle i18n;

    public PaperReceiverGuard(Logger logger, PaperVisaConfig config, I18nBundle i18n) {
        this.logger = logger;
        this.config = config;
        this.i18n = i18n;
    }

    public void updateRuntime(PaperVisaConfig newConfig, I18nBundle newI18n) {
        this.config = newConfig;
        this.i18n = newI18n;
    }

    /**
     * Strictly validates a badge identifier against {@code ^[a-z0-9_-]{1,16}$}.
     * Never permits raw MiniMessage tags such as {@code <click:...>}.
     *
     * @return sanitized identifier or empty string if invalid
     */
    public static String sanitizeBadgeId(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String trimmed = raw.trim();
        return SAFE_BADGE_PATTERN.matcher(trimmed).matches() ? trimmed : "";
    }

    /**
     * Performs read-only startup diagnostics against {@code server.properties}.
     */
    public void runStartupDiagnostics(Path serverRootDir) {
        PaperVisaConfig.ReceiverCompanionConfig rc = this.config.receiverCompanion();
        if (!rc.enabled()) {
            return;
        }
        I18nBundle bundle = this.i18n;
        Path propsPath = serverRootDir.resolve("server.properties");
        if (!Files.isRegularFile(propsPath)) {
            logger.warning(stripMiniMessageTags(bundle.get(
                    "receiver.diag-properties-unreadable",
                    Map.of("path", propsPath.toAbsolutePath().toString())
            )));
            return;
        }

        Properties props = new Properties();
        try (BufferedReader reader = Files.newBufferedReader(propsPath, StandardCharsets.UTF_8)) {
            props.load(reader);
        } catch (IOException ex) {
            logger.warning(stripMiniMessageTags(bundle.get(
                    "receiver.diag-properties-unreadable",
                    Map.of("path", propsPath.toAbsolutePath().toString())
            )) + " (" + ex.getMessage() + ")");
            return;
        }

        String acceptsTransfers = props.getProperty("accepts-transfers", "false").trim();
        if (!"true".equalsIgnoreCase(acceptsTransfers)) {
            logger.info(stripMiniMessageTags(bundle.get("receiver.diag-accepts-transfers-disabled")));
        }

        if (rc.checkEnforceSecureProfile()) {
            String enforceSecureProfile = props.getProperty("enforce-secure-profile", "true").trim();
            if ("true".equalsIgnoreCase(enforceSecureProfile)) {
                logger.info(stripMiniMessageTags(bundle.get("receiver.diag-enforce-secure-profile-enabled")));
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerJoin(PlayerJoinEvent event) {
        PaperVisaConfig.ReceiverCompanionConfig rc = this.config.receiverCompanion();
        if (!rc.enabled() || !rc.autoDeopUnexpectedFederatedVisitors()) {
            return;
        }

        String prefix = rc.federatedPrefix();
        if (prefix == null || prefix.isEmpty()) {
            return;
        }

        Player player = event.getPlayer();
        String name = player.getName();
        if (!name.startsWith(prefix) || !player.isOp()) {
            return;
        }

        Set<String> allowlist = rc.explicitFederatedAdmins();
        String lowerName = name.toLowerCase(Locale.ROOT);
        String lowerUuid = player.getUniqueId().toString().toLowerCase(Locale.ROOT);
        if (allowlist.contains(lowerName) || allowlist.contains(lowerUuid)) {
            return;
        }

        player.setOp(false);
        String msg = stripMiniMessageTags(this.i18n.get(
                "receiver.auto-deop-warning",
                Map.of(
                        "player", name,
                        "uuid", player.getUniqueId().toString()
                )
        ));
        logger.warning("[SECURITY] " + msg);
    }

    private static String stripMiniMessageTags(String input) {
        if (input == null) {
            return "";
        }
        return input.replaceAll("<[^>]+>", "");
    }
}
