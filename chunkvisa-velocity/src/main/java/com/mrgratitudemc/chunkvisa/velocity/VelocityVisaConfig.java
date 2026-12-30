package com.mrgratitudemc.chunkvisa.velocity;

import com.mrgratitudemc.chunkvisa.core.Ed25519KeySupport;
import com.mrgratitudemc.chunkvisa.core.FederationPolicyEngine;
import com.mrgratitudemc.chunkvisa.core.TicketWireCodec;
import com.mrgratitudemc.chunkvisa.spi.IpBindingMode;
import com.mrgratitudemc.chunkvisa.spi.IssuerTrustSpec;
import com.mrgratitudemc.chunkvisa.spi.KeyDirectorySpi;
import com.mrgratitudemc.chunkvisa.spi.SessionPolicy;
import com.mrgratitudemc.chunkvisa.spi.TrustTier;
import org.slf4j.Logger;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Immutable YAML-backed configuration and {@link KeyDirectorySpi} snapshot for the
 * ChunkVisa Velocity Verifier.
 */
public final class VelocityVisaConfig implements KeyDirectorySpi {

    private static final String CONFIG_FILE_NAME = "config.yml";
    private static final String DEFAULT_SERVER_ID = "velocity-verifier-1";
    private static final String DEFAULT_LOCALE = "en_US";
    private static final int DEFAULT_CLOCK_SKEW_SECONDS = 5;
    private static final long DEFAULT_COOKIE_TIMEOUT_MS = 1500L;
    private static final int DEFAULT_MAX_PENDING_PER_IP = 3;
    private static final int DEFAULT_MAX_NONCE_ENTRIES = 200_000;
    private static final String DEFAULT_IDENTITY_PREFIX = "~";
    private static final String DEFAULT_PRIVATE_KEY_FILE = "keys/private.key";
    private static final String DEFAULT_PUBLIC_KEY_FILE = "keys/public.key";
    private static final Pattern IDENTITY_PREFIX_PATTERN = Pattern.compile("^[\\x21-\\x7E]{0,6}$");
    private static final byte[] KEYPAIR_PROBE_BYTES = "chunkvisa-keypair-check".getBytes(StandardCharsets.UTF_8);

    private final Path dataDir;
    private final String serverId;
    private final String locale;
    private final int clockSkewSeconds;
    private final long cookieTimeoutMs;
    private final int maxPendingPerIp;
    private final int maxNonceEntries;
    private final boolean checkVirtualHostPort;
    private final boolean allowUnsignedTransfersAsOnline;
    private final boolean requireTicketForAllTransfers;

    private final String identityPrefix;
    private final Set<String> protectedUsernames;
    private final Path opsJsonPath;
    private final boolean stripMismatchedIdentifiedKey;

    private final String returnPrivateKeyFile;
    private final String returnPublicKeyFile;
    private final PrivateKey returnPrivateKey;
    private final PublicKey returnPublicKey;
    private final byte[] returnPublicKeyEncoded;

    private final Map<String, List<String>> groups;
    private final Map<String, IssuerTrustSpec> issuersById;
    private final Map<String, IssuerTrustSpec> issuersByKidHex;

    private VelocityVisaConfig(
            Path dataDir,
            String serverId,
            String locale,
            int clockSkewSeconds,
            long cookieTimeoutMs,
            int maxPendingPerIp,
            int maxNonceEntries,
            boolean checkVirtualHostPort,
            boolean allowUnsignedTransfersAsOnline,
            boolean requireTicketForAllTransfers,
            String identityPrefix,
            Set<String> protectedUsernames,
            Path opsJsonPath,
            boolean stripMismatchedIdentifiedKey,
            String returnPrivateKeyFile,
            String returnPublicKeyFile,
            PrivateKey returnPrivateKey,
            PublicKey returnPublicKey,
            byte[] returnPublicKeyEncoded,
            Map<String, List<String>> groups,
            Map<String, IssuerTrustSpec> issuersById,
            Map<String, IssuerTrustSpec> issuersByKidHex
    ) {
        this.dataDir = dataDir;
        this.serverId = serverId;
        this.locale = locale;
        this.clockSkewSeconds = clockSkewSeconds;
        this.cookieTimeoutMs = cookieTimeoutMs;
        this.maxPendingPerIp = maxPendingPerIp;
        this.maxNonceEntries = maxNonceEntries;
        this.checkVirtualHostPort = checkVirtualHostPort;
        this.allowUnsignedTransfersAsOnline = allowUnsignedTransfersAsOnline;
        this.requireTicketForAllTransfers = requireTicketForAllTransfers;
        this.identityPrefix = identityPrefix;
        this.protectedUsernames = Collections.unmodifiableSet(protectedUsernames);
        this.opsJsonPath = opsJsonPath;
        this.stripMismatchedIdentifiedKey = stripMismatchedIdentifiedKey;
        this.returnPrivateKeyFile = returnPrivateKeyFile;
        this.returnPublicKeyFile = returnPublicKeyFile;
        this.returnPrivateKey = returnPrivateKey;
        this.returnPublicKey = returnPublicKey;
        this.returnPublicKeyEncoded = returnPublicKeyEncoded == null
                ? null
                : Arrays.copyOf(returnPublicKeyEncoded, returnPublicKeyEncoded.length);
        this.groups = Collections.unmodifiableMap(groups);
        this.issuersById = Collections.unmodifiableMap(issuersById);
        this.issuersByKidHex = Collections.unmodifiableMap(issuersByKidHex);
    }

    public static VelocityVisaConfig load(Path dataDir, Logger logger) throws IOException {
        Files.createDirectories(dataDir);
        Path configFile = dataDir.resolve(CONFIG_FILE_NAME);
        if (!Files.exists(configFile)) {
            copyDefaultConfig(configFile, logger);
        }

        Map<String, Object> root = loadYamlMap(configFile);

        String serverId = readString(root, "server-id", DEFAULT_SERVER_ID).trim();
        if (serverId.isEmpty() || !TicketWireCodec.isValidIssuerOrAudId(serverId)) {
            logger.warn("Invalid server-id '{}'; falling back to '{}'", serverId, DEFAULT_SERVER_ID);
            serverId = DEFAULT_SERVER_ID;
        }

        String locale = readString(root, "locale", DEFAULT_LOCALE).trim();
        int clockSkewSeconds = clampInt(
                readInt(root, "clock-skew-seconds", DEFAULT_CLOCK_SKEW_SECONDS),
                0,
                TicketWireCodec.MAX_CLOCK_SKEW_SECONDS
        );
        long cookieTimeoutMs = clampLong(
                readLong(root, "cookie-timeout-ms", DEFAULT_COOKIE_TIMEOUT_MS),
                CookieLoginFrameHandler.MIN_TIMEOUT_MILLIS,
                CookieLoginFrameHandler.MAX_TIMEOUT_MILLIS
        );
        int maxPendingPerIp = clampInt(readInt(root, "max-pending-per-ip", DEFAULT_MAX_PENDING_PER_IP), 1, 64);
        int maxNonceEntries = clampInt(readInt(root, "max-nonce-entries", DEFAULT_MAX_NONCE_ENTRIES), 1000, 5_000_000);
        boolean checkVirtualHostPort = readBoolean(root, "check-virtual-host-port", false);
        boolean allowUnsignedTransfersAsOnline = readBoolean(root, "allow-unsigned-transfers-as-online", true);
        boolean requireTicketForAllTransfers = readBoolean(root, "require-ticket-for-all-transfers", false);

        Map<String, Object> identitySection = readMap(root, "identity");
        String identityPrefix = readString(identitySection, "prefix", DEFAULT_IDENTITY_PREFIX).trim();
        if (!IDENTITY_PREFIX_PATTERN.matcher(identityPrefix).matches()) {
            logger.warn(
                    "Invalid identity.prefix '{}' (must match ^[\\x21-\\x7E]{0,6}$); falling back to '{}'",
                    identityPrefix,
                    DEFAULT_IDENTITY_PREFIX
            );
            identityPrefix = DEFAULT_IDENTITY_PREFIX;
        }
        if (".".equals(identityPrefix)) {
            logger.warn(
                    "Configured identity.prefix is '.' which may collide with Floodgate Bedrock usernames. "
                            + "Consider using '~' or another distinct prefix."
            );
        }
        Set<String> protectedUsernames = new LinkedHashSet<>(readStringList(identitySection, "protected-usernames"));
        String opsJsonRaw = readString(identitySection, "ops-json-path", "").trim();
        Path opsJsonPath = opsJsonRaw.isEmpty() ? null : Path.of(opsJsonRaw);
        boolean stripMismatchedIdentifiedKey = readBoolean(identitySection, "strip-mismatched-identified-key", true);

        Map<String, Object> returnSigningSection = readMap(root, "return-signing");
        String returnPrivateKeyFile = readString(returnSigningSection, "private-key-file", DEFAULT_PRIVATE_KEY_FILE).trim();
        String returnPublicKeyFile = readString(returnSigningSection, "public-key-file", DEFAULT_PUBLIC_KEY_FILE).trim();
        PrivateKey returnPrivateKey = null;
        PublicKey returnPublicKey = null;
        byte[] returnPublicKeyEncoded = null;
        if (!returnPrivateKeyFile.isEmpty() && !returnPublicKeyFile.isEmpty()) {
            Optional<Path> privPathOpt = resolveWithinDataDir(dataDir, returnPrivateKeyFile);
            Optional<Path> pubPathOpt = resolveWithinDataDir(dataDir, returnPublicKeyFile);
            if (privPathOpt.isEmpty() || pubPathOpt.isEmpty()) {
                logger.warn(
                        "Rejected return-signing key path outside data directory (private='{}', public='{}')",
                        returnPrivateKeyFile,
                        returnPublicKeyFile
                );
            } else {
                Path privPath = privPathOpt.get();
                Path pubPath = pubPathOpt.get();
                if (Files.isRegularFile(privPath) && Files.isRegularFile(pubPath)) {
                    try {
                        String privContent = Files.readString(privPath, StandardCharsets.UTF_8);
                        String pubContent = Files.readString(pubPath, StandardCharsets.UTF_8);
                        PrivateKey candidatePriv = Ed25519KeySupport.decodePrivateKeyBase64(privContent);
                        PublicKey candidatePub = Ed25519KeySupport.decodePublicKeyBase64(pubContent);
                        byte[] probeSig = Ed25519KeySupport.sign(candidatePriv, KEYPAIR_PROBE_BYTES);
                        if (!Ed25519KeySupport.verify(candidatePub, KEYPAIR_PROBE_BYTES, probeSig)) {
                            logger.warn(
                                    "Return-signing private/public keypair mismatch detected in {}/{}; disabling return signing.",
                                    privPath,
                                    pubPath
                            );
                        } else {
                            returnPrivateKey = candidatePriv;
                            returnPublicKey = candidatePub;
                            returnPublicKeyEncoded = candidatePub.getEncoded();
                            logger.info(
                                    "Loaded local return-signing Ed25519 keypair (kid={})",
                                    Ed25519KeySupport.toHex(Ed25519KeySupport.computeKid(returnPublicKey))
                            );
                        }
                    } catch (Exception ex) {
                        logger.warn("Failed to load return-signing keypair from {}/{}: {}", privPath, pubPath, ex.getMessage());
                        returnPrivateKey = null;
                        returnPublicKey = null;
                        returnPublicKeyEncoded = null;
                    }
                }
            }
        }

        Map<String, List<String>> groups = new LinkedHashMap<>();
        Map<String, Object> groupsSection = readMap(root, "groups");
        for (Map.Entry<String, Object> entry : groupsSection.entrySet()) {
            String groupName = entry.getKey().trim();
            if (!groupName.isEmpty()) {
                groups.put(groupName, List.copyOf(asStringList(entry.getValue())));
            }
        }

        Map<String, IssuerTrustSpec> issuersById = new LinkedHashMap<>();
        Map<String, IssuerTrustSpec> issuersByKidHex = new LinkedHashMap<>();
        Map<String, Object> issuersSection = readMap(root, "issuers");
        for (Map.Entry<String, Object> entry : issuersSection.entrySet()) {
            String issuerId = entry.getKey().trim();
            if (issuerId.isEmpty() || !TicketWireCodec.isValidIssuerOrAudId(issuerId)) {
                logger.warn("Skipping issuer with invalid identifier '{}'", issuerId);
                continue;
            }
            if (issuersById.containsKey(issuerId)) {
                logger.warn("Skipping duplicate issuer identifier '{}' (after trimming)", issuerId);
                continue;
            }
            if (!(entry.getValue() instanceof Map<?, ?> rawSpec)) {
                logger.warn("Skipping issuer '{}': expected a YAML mapping", issuerId);
                continue;
            }
            Map<String, Object> specMap = coerceStringKeyMap(rawSpec);
            String pubKeyRaw = readString(specMap, "public-key-ed25519", "").trim();
            if (pubKeyRaw.isEmpty() || pubKeyRaw.startsWith("REPLACE_WITH")) {
                logger.warn("Skipping issuer '{}': public-key-ed25519 is not configured", issuerId);
                continue;
            }

            PublicKey publicKey;
            byte[] kid;
            byte[] encoded;
            try {
                publicKey = Ed25519KeySupport.decodePublicKeyBase64(pubKeyRaw);
                kid = Ed25519KeySupport.computeKid(publicKey);
                encoded = publicKey.getEncoded();
            } catch (IllegalArgumentException ex) {
                logger.warn("Skipping issuer '{}': invalid Ed25519 public key ({})", issuerId, ex.getMessage());
                continue;
            }

            TrustTier trustTier = TrustTier.parse(readString(specMap, "trust-tier", "GUEST"), TrustTier.GUEST);
            SessionPolicy sessionPolicy = SessionPolicy.parse(
                    readString(specMap, "upstream-session-policy", "MOJANG_STRICT"),
                    SessionPolicy.MOJANG_STRICT
            );
            boolean operatorComplianceConfirmed = readBoolean(specMap, "operator-eula-compliance-confirmed", false);
            IpBindingMode ipBinding = IpBindingMode.parse(
                    readString(specMap, "ip-binding", "NONE"),
                    IpBindingMode.NONE
            );
            int maxConcurrentVisitors = Math.max(0, readInt(specMap, "max-concurrent-visitors", 0));
            boolean allowReturn = readBoolean(specMap, "allow-return", false);
            boolean allowRetransfer = readBoolean(specMap, "allow-retransfer", false);
            String returnEndpoint = readString(specMap, "return-endpoint", "").trim();
            String returnTargetAud = readString(specMap, "return-target-aud", "").trim();
            List<String> allowedSourceGroups = readStringList(specMap, "allowed-source-groups");
            String openWindow = readString(specMap, "open-window", "").trim();
            if (!openWindow.isEmpty() && !FederationPolicyEngine.isValidOpenWindowSpec(openWindow)) {
                logger.warn(
                        "Issuer '{}' has invalid open-window specification '{}'",
                        issuerId,
                        openWindow
                );
            }
            String targetBackendServer = readString(specMap, "target-backend-server", "").trim();
            String badgeTemplate = readString(specMap, "badge-template", "");

            IssuerTrustSpec spec = new IssuerTrustSpec(
                    issuerId,
                    publicKey,
                    kid,
                    encoded,
                    trustTier,
                    sessionPolicy,
                    operatorComplianceConfirmed,
                    ipBinding,
                    maxConcurrentVisitors,
                    allowReturn,
                    allowRetransfer,
                    returnEndpoint,
                    returnTargetAud,
                    allowedSourceGroups,
                    openWindow,
                    targetBackendServer,
                    badgeTemplate
            );

            String kidHex = Ed25519KeySupport.toHex(kid);
            if (issuersByKidHex.containsKey(kidHex)) {
                logger.warn(
                        "Skipping issuer '{}': duplicate public key fingerprint kid={} already assigned to '{}'",
                        issuerId,
                        kidHex,
                        issuersByKidHex.get(kidHex).issuerId()
                );
                continue;
            }
            issuersById.put(issuerId, spec);
            issuersByKidHex.put(kidHex, spec);
        }
        if (issuersById.size() > CookieLoginFrameHandler.MAX_COOKIE_KEYS) {
            logger.warn(
                    "Configured {} valid issuers, exceeding the single-RTT login cookie limit of {}. "
                            + "Only the first {} issuers will be queried during LOGIN cookie exchange.",
                    issuersById.size(),
                    CookieLoginFrameHandler.MAX_COOKIE_KEYS,
                    CookieLoginFrameHandler.MAX_COOKIE_KEYS
            );
        }

        return new VelocityVisaConfig(
                dataDir,
                serverId,
                locale,
                clockSkewSeconds,
                cookieTimeoutMs,
                maxPendingPerIp,
                maxNonceEntries,
                checkVirtualHostPort,
                allowUnsignedTransfersAsOnline,
                requireTicketForAllTransfers,
                identityPrefix,
                protectedUsernames,
                opsJsonPath,
                stripMismatchedIdentifiedKey,
                returnPrivateKeyFile,
                returnPublicKeyFile,
                returnPrivateKey,
                returnPublicKey,
                returnPublicKeyEncoded,
                groups,
                issuersById,
                issuersByKidHex
        );
    }

    @Override
    public Optional<IssuerTrustSpec> findByKid(byte[] kid) {
        if (kid == null || kid.length == 0) {
            return Optional.empty();
        }
        return Optional.ofNullable(issuersByKidHex.get(Ed25519KeySupport.toHex(kid)));
    }

    @Override
    public Optional<IssuerTrustSpec> findByIssuerId(String issuerId) {
        if (issuerId == null || issuerId.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(issuersById.get(issuerId));
    }

    @Override
    public Collection<IssuerTrustSpec> allIssuers() {
        return issuersById.values();
    }

    public Path dataDir() {
        return dataDir;
    }

    public String serverId() {
        return serverId;
    }

    public String locale() {
        return locale;
    }

    public int clockSkewSeconds() {
        return clockSkewSeconds;
    }

    public long cookieTimeoutMs() {
        return cookieTimeoutMs;
    }

    public int maxPendingPerIp() {
        return maxPendingPerIp;
    }

    public int maxNonceEntries() {
        return maxNonceEntries;
    }

    public boolean checkVirtualHostPort() {
        return checkVirtualHostPort;
    }

    public boolean allowUnsignedTransfersAsOnline() {
        return allowUnsignedTransfersAsOnline;
    }

    public boolean requireTicketForAllTransfers() {
        return requireTicketForAllTransfers;
    }

    public String identityPrefix() {
        return identityPrefix;
    }

    public Set<String> protectedUsernames() {
        return protectedUsernames;
    }

    public Path opsJsonPath() {
        return opsJsonPath;
    }

    public boolean stripMismatchedIdentifiedKey() {
        return stripMismatchedIdentifiedKey;
    }

    public String returnPrivateKeyFile() {
        return returnPrivateKeyFile;
    }

    public String returnPublicKeyFile() {
        return returnPublicKeyFile;
    }

    public boolean hasReturnSigningKeypair() {
        return returnPrivateKey != null && returnPublicKey != null && returnPublicKeyEncoded != null;
    }

    public PrivateKey returnPrivateKey() {
        return returnPrivateKey;
    }

    public PublicKey returnPublicKey() {
        return returnPublicKey;
    }

    public byte[] returnPublicKeyEncoded() {
        return returnPublicKeyEncoded == null
                ? null
                : Arrays.copyOf(returnPublicKeyEncoded, returnPublicKeyEncoded.length);
    }

    public Map<String, List<String>> groups() {
        return groups;
    }

    /**
     * Resolves a configured relative key path and rejects traversal or absolute escapes
     * outside {@code dataDir}.
     */
    static Optional<Path> resolveWithinDataDir(Path dataDir, String configuredPath) {
        if (dataDir == null || configuredPath == null || configuredPath.isBlank()) {
            return Optional.empty();
        }
        try {
            Path base = dataDir.toAbsolutePath().normalize();
            Path resolved = base.resolve(configuredPath.trim()).normalize();
            if (!resolved.startsWith(base) || resolved.equals(base)) {
                return Optional.empty();
            }
            return Optional.of(resolved);
        } catch (RuntimeException ex) {
            return Optional.empty();
        }
    }

    private static void copyDefaultConfig(Path target, Logger logger) throws IOException {
        try (InputStream in = VelocityVisaConfig.class.getClassLoader().getResourceAsStream(CONFIG_FILE_NAME)) {
            if (in != null) {
                Files.copy(in, target);
                logger.info("Created default ChunkVisa configuration at {}", target);
            } else {
                Files.writeString(target, "server-id: " + DEFAULT_SERVER_ID + "\nlocale: " + DEFAULT_LOCALE + "\nissuers: {}\n", StandardCharsets.UTF_8);
                logger.warn("Bundled default config.yml not found; created minimal config at {}", target);
            }
        }
    }

    private static Map<String, Object> loadYamlMap(Path file) throws IOException {
        LoaderOptions options = new LoaderOptions();
        options.setAllowDuplicateKeys(false);
        Yaml yaml = new Yaml(new SafeConstructor(options));
        try (Reader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            Object loaded = yaml.load(reader);
            if (loaded instanceof Map<?, ?> rawMap) {
                return coerceStringKeyMap(rawMap);
            }
            return Collections.emptyMap();
        } catch (RuntimeException ex) {
            throw new IOException("Failed to parse YAML file " + file + ": " + ex.getMessage(), ex);
        }
    }

    private static Map<String, Object> coerceStringKeyMap(Map<?, ?> raw) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : raw.entrySet()) {
            if (entry.getKey() != null) {
                out.put(String.valueOf(entry.getKey()), entry.getValue());
            }
        }
        return out;
    }

    private static Map<String, Object> readMap(Map<String, Object> map, String key) {
        Object val = map.get(key);
        if (val instanceof Map<?, ?> nested) {
            return coerceStringKeyMap(nested);
        }
        return Collections.emptyMap();
    }

    private static String readString(Map<String, Object> map, String key, String fallback) {
        Object val = map.get(key);
        return val == null ? fallback : String.valueOf(val);
    }

    private static int readInt(Map<String, Object> map, String key, int fallback) {
        Object val = map.get(key);
        if (val instanceof Number num) {
            return num.intValue();
        }
        if (val instanceof String str) {
            try {
                return Integer.parseInt(str.trim());
            } catch (NumberFormatException ignored) {
                return fallback;
            }
        }
        return fallback;
    }

    private static long readLong(Map<String, Object> map, String key, long fallback) {
        Object val = map.get(key);
        if (val instanceof Number num) {
            return num.longValue();
        }
        if (val instanceof String str) {
            try {
                return Long.parseLong(str.trim());
            } catch (NumberFormatException ignored) {
                return fallback;
            }
        }
        return fallback;
    }

    private static boolean readBoolean(Map<String, Object> map, String key, boolean fallback) {
        Object val = map.get(key);
        if (val instanceof Boolean boolVal) {
            return boolVal;
        }
        if (val instanceof String str) {
            String normalized = str.trim().toLowerCase(Locale.ROOT);
            if ("true".equals(normalized)) {
                return true;
            }
            if ("false".equals(normalized)) {
                return false;
            }
        }
        return fallback;
    }

    private static List<String> readStringList(Map<String, Object> map, String key) {
        return asStringList(map.get(key));
    }

    private static List<String> asStringList(Object val) {
        if (!(val instanceof Collection<?> col)) {
            return List.of();
        }
        List<String> out = new ArrayList<>(col.size());
        for (Object item : col) {
            if (item != null) {
                String trimmed = String.valueOf(item).trim();
                if (!trimmed.isEmpty()) {
                    out.add(trimmed);
                }
            }
        }
        return out;
    }

    private static int clampInt(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private static long clampLong(long value, long min, long max) {
        return Math.max(min, Math.min(max, value));
    }
}
