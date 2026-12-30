package com.mrgratitudemc.chunkvisa.core;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Layered YAML internationalization bundle with built-in English defaults,
 * classpath resource overlay, automatic system locale detection, and disk override support.
 */
public final class I18nBundle {

    public static final String DEFAULT_LOCALE = "en_US";
    public static final String AUTO_LOCALE = "auto";
    public static final List<String> BUNDLED_LOCALES = List.of(
            "en_US",
            "zh_CN",
            "zh_TW",
            "ja_JP",
            "ko_KR",
            "es_ES",
            "pt_BR",
            "ru_RU",
            "de_DE"
    );

    private static final Pattern SAFE_LOCALE_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{2,32}$");
    private static final Pattern PLACEHOLDER_PATTERN = Pattern.compile("\\{([a-zA-Z0-9_]+)\\}");

    private final Path dataDir;
    private final String locale;
    private final ClassLoader resourceLoader;
    private volatile Map<String, String> messages = buildDefaultEnglishMessages();

    public I18nBundle(Path dataDir, String locale, ClassLoader resourceLoader) {
        this(dataDir, locale, resourceLoader, Locale.getDefault());
    }

    public I18nBundle(Path dataDir, String locale, ClassLoader resourceLoader, Locale systemLocale) {
        this.dataDir = dataDir;
        this.locale = resolveLocale(locale, systemLocale);
        this.resourceLoader = resourceLoader;
    }

    /**
     * Extracts all bundled {@code lang/*.yml} files into {@code dataDir/lang/} if not already present.
     * Existing operator-edited files on disk are never overwritten.
     *
     * @return number of newly extracted language files
     */
    public static int extractBundledLanguages(Path dataDir, ClassLoader resourceLoader) throws IOException {
        if (dataDir == null || resourceLoader == null) {
            return 0;
        }
        Path langDir = dataDir.resolve("lang");
        Files.createDirectories(langDir);
        int extracted = 0;
        for (String code : BUNDLED_LOCALES) {
            Path target = langDir.resolve(code + ".yml");
            if (Files.exists(target)) {
                continue;
            }
            try (InputStream in = resourceLoader.getResourceAsStream("lang/" + code + ".yml")) {
                if (in != null) {
                    Files.copy(in, target);
                    extracted++;
                }
            }
        }
        return extracted;
    }

    /**
     * Resolves a configured locale string (including {@code "auto"}) against the current JVM default locale.
     */
    public static String resolveLocale(String raw) {
        return resolveLocale(raw, Locale.getDefault());
    }

    /**
     * Resolves a configured locale string (including {@code "auto"}) against the supplied system locale.
     * Preserves explicit custom locale codes for disk overrides while rejecting unsafe path characters.
     */
    public static String resolveLocale(String raw, Locale systemLocale) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT_LOCALE;
        }
        String trimmed = raw.trim();
        if (AUTO_LOCALE.equalsIgnoreCase(trimmed)) {
            return resolveFromSystemLocale(systemLocale);
        }
        String normalized = trimmed.replace('-', '_');
        for (String bundled : BUNDLED_LOCALES) {
            if (bundled.equalsIgnoreCase(normalized)) {
                return bundled;
            }
        }
        return SAFE_LOCALE_PATTERN.matcher(trimmed).matches() ? trimmed : DEFAULT_LOCALE;
    }

    private static String resolveFromSystemLocale(Locale systemLocale) {
        if (systemLocale == null) {
            return DEFAULT_LOCALE;
        }
        String lang = systemLocale.getLanguage().toLowerCase(Locale.ROOT);
        String country = systemLocale.getCountry().toUpperCase(Locale.ROOT);
        String script = systemLocale.getScript();
        return switch (lang) {
            case "zh" -> ("TW".equals(country)
                    || "HK".equals(country)
                    || "MO".equals(country)
                    || "Hant".equalsIgnoreCase(script))
                    ? "zh_TW"
                    : "zh_CN";
            case "ja" -> "ja_JP";
            case "ko" -> "ko_KR";
            case "es" -> "es_ES";
            case "pt" -> "pt_BR";
            case "ru" -> "ru_RU";
            case "de" -> "de_DE";
            default -> DEFAULT_LOCALE;
        };
    }

    public void load() {
        Map<String, String> merged = buildDefaultEnglishMessages();

        if (resourceLoader != null) {
            if (!DEFAULT_LOCALE.equals(locale)) {
                overlayFromClasspath(merged, "lang/" + DEFAULT_LOCALE + ".yml");
            }
            overlayFromClasspath(merged, "lang/" + locale + ".yml");
        }

        if (dataDir != null) {
            Path diskFile = dataDir.resolve("lang").resolve(locale + ".yml");
            if (Files.isRegularFile(diskFile)) {
                overlayFromDisk(merged, diskFile);
            }
        }

        this.messages = Collections.unmodifiableMap(merged);
    }

    public String get(String key) {
        if (key == null) {
            return "";
        }
        return messages.getOrDefault(key, key);
    }

    public String get(String key, Map<String, String> placeholders) {
        String rendered = get(key);
        if (placeholders == null || placeholders.isEmpty()) {
            return rendered;
        }
        Matcher matcher = PLACEHOLDER_PATTERN.matcher(rendered);
        StringBuilder sb = new StringBuilder(rendered.length() + 16);
        while (matcher.find()) {
            String placeholderKey = matcher.group(1);
            if (placeholders.containsKey(placeholderKey)) {
                String val = placeholders.get(placeholderKey);
                matcher.appendReplacement(sb, Matcher.quoteReplacement(val == null ? "" : val));
            } else {
                matcher.appendReplacement(sb, Matcher.quoteReplacement(matcher.group(0)));
            }
        }
        matcher.appendTail(sb);
        return sb.toString();
    }

    public String activeLocale() {
        return locale;
    }

    private void overlayFromClasspath(Map<String, String> target, String resourcePath) {
        try (InputStream in = resourceLoader.getResourceAsStream(resourcePath)) {
            if (in == null) {
                return;
            }
            try (Reader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
                parseAndMergeYaml(target, reader);
            }
        } catch (IOException ignored) {
            // Optional classpath overlay; keep previous layers intact
        }
    }

    private void overlayFromDisk(Map<String, String> target, Path diskFile) {
        try (Reader reader = Files.newBufferedReader(diskFile, StandardCharsets.UTF_8)) {
            parseAndMergeYaml(target, reader);
        } catch (IOException ignored) {
            // Optional disk override; keep previous layers intact
        }
    }

    private static void parseAndMergeYaml(Map<String, String> target, Reader reader) {
        LoaderOptions options = new LoaderOptions();
        options.setAllowDuplicateKeys(false);
        Yaml yaml = new Yaml(new SafeConstructor(options));
        Object loaded;
        try {
            loaded = yaml.load(reader);
        } catch (RuntimeException ex) {
            return;
        }
        if (loaded instanceof Map<?, ?> map) {
            flattenInto("", map, target);
        }
    }

    private static void flattenInto(String prefix, Map<?, ?> source, Map<String, String> target) {
        for (Map.Entry<?, ?> entry : source.entrySet()) {
            Object rawKey = entry.getKey();
            if (rawKey == null) {
                continue;
            }
            String keyPart = String.valueOf(rawKey).trim();
            if (keyPart.isEmpty()) {
                continue;
            }
            String fullKey = prefix.isEmpty() ? keyPart : prefix + "." + keyPart;
            Object val = entry.getValue();
            if (val instanceof Map<?, ?> nested) {
                flattenInto(fullKey, nested, target);
            } else if (val != null) {
                target.put(fullKey, String.valueOf(val));
            }
        }
    }

    private static Map<String, String> buildDefaultEnglishMessages() {
        Map<String, String> defaults = new LinkedHashMap<>();
        defaults.put("deny.invalid_frame", "Transfer ticket is malformed or invalid.");
        defaults.put("deny.unknown_issuer", "Transfer ticket issuer is not trusted or has been revoked.");
        defaults.put("deny.audience_mismatch", "Transfer ticket is not valid for this destination server.");
        defaults.put("deny.virtual_host_mismatch", "Transfer ticket host or port does not match this connection.");
        defaults.put("deny.username_mismatch", "Transfer ticket player identity does not match this connection.");
        defaults.put("deny.expired", "Transfer ticket has expired or clock skew exceeded limits.");
        defaults.put("deny.invalid_signature", "Transfer ticket cryptographic signature verification failed.");
        defaults.put("deny.subnet_mismatch", "Transfer ticket network binding does not match your connection.");
        defaults.put("deny.policy_gate", "Arrival denied by destination federation policy.");
        defaults.put(
                "deny.compliance_unconfirmed",
                "Delegated upstream session mode is disabled pending operator compliance confirmation."
        );
        defaults.put("deny.replay", "Transfer ticket has already been redeemed.");
        defaults.put("deny.capacity_fail_closed", "Destination verifier is temporarily at capacity; please retry shortly.");
        defaults.put("deny.collision_guard", "Username conflicts with a protected or online-mode verified account.");
        defaults.put("transfer.issuing", "Issuing signed transfer ticket for {target}...");
        defaults.put("transfer.denied", "Transfer denied: {reason}");
        defaults.put("transfer.returned", "Returning to upstream server {source}...");
        defaults.put("arrival.welcome", "Welcome federated visitor {player} from {source}.");
        return defaults;
    }
}
