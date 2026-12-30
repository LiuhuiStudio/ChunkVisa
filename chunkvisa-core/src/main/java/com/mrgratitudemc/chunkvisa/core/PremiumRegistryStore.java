package com.mrgratitudemc.chunkvisa.core;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileTime;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Online-mode verified registry storing {@code lowercase_username -> mojang_uuid} mappings
 * to prevent delegated upstream sessions from colliding with verified Mojang accounts or
 * protected server operators.
 *
 * <p>Uses SQLite in WAL mode when the SQLite JDBC driver is available on the runtime
 * classpath, and automatically falls back to atomic JSON persistence otherwise.
 */
public final class PremiumRegistryStore {

    private static final String SQLITE_FILE = "premium_registry.db";
    private static final String JSON_FILE = "premium_registry.json";
    private static final String JSON_TEMP_FILE = "premium_registry.json.tmp";

    private record OpsSnapshot(Path path, FileTime lastModifiedTime, long size, Set<String> opNamesLower) {
    }

    private final Path dataDir;
    private final Logger logger;
    private final Gson gson = new GsonBuilder().setPrettyPrinting().create();
    private final ConcurrentHashMap<String, UUID> cache = new ConcurrentHashMap<>();
    private final Object ioLock = new Object();
    private final Object opsLock = new Object();

    private Connection sqliteConnection;
    private boolean useJsonFallback;
    private volatile boolean sqlitePreloaded;
    private volatile OpsSnapshot opsSnapshot;

    public PremiumRegistryStore(Path dataDir, Logger logger) {
        this.dataDir = Objects.requireNonNull(dataDir, "dataDir");
        this.logger = logger == null ? Logger.getLogger(PremiumRegistryStore.class.getName()) : logger;
    }

    public void init() {
        synchronized (ioLock) {
            try {
                Files.createDirectories(dataDir);
            } catch (IOException ex) {
                throw new IllegalStateException("Failed to create registry data directory: " + dataDir, ex);
            }

            if (tryInitSqlite()) {
                useJsonFallback = false;
                sqlitePreloaded = loadSqliteIntoCache();
                migrateJsonIfPresent();
                return;
            }

            useJsonFallback = true;
            sqlitePreloaded = false;
            loadJsonIntoCache();
        }
    }

    public void recordOnlinePlayer(String username, UUID mojangUuid) {
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("username must not be null or blank");
        }
        Objects.requireNonNull(mojangUuid, "mojangUuid");
        String lower = username.trim().toLowerCase(Locale.ROOT);

        synchronized (ioLock) {
            cache.put(lower, mojangUuid);
            if (!useJsonFallback && sqliteConnection != null) {
                upsertSqlite(lower, mojangUuid);
            } else {
                persistJsonAtomic();
            }
        }
    }

    public boolean hasPremiumConflict(String username, UUID incomingUuid) {
        if (username == null || username.isBlank()) {
            return false;
        }
        String lower = username.trim().toLowerCase(Locale.ROOT);
        UUID registered = cache.get(lower);
        if (registered == null && !sqlitePreloaded) {
            registered = lookupSqliteOnMiss(lower);
        }
        if (registered == null) {
            return false;
        }
        return !registered.equals(incomingUuid);
    }

    public boolean isProtectedName(String username, Set<String> configuredProtected, Path opsJsonPath) {
        if (username == null || username.isBlank()) {
            return false;
        }
        String lower = username.trim().toLowerCase(Locale.ROOT);

        if (configuredProtected != null) {
            for (String candidate : configuredProtected) {
                if (candidate != null && candidate.trim().toLowerCase(Locale.ROOT).equals(lower)) {
                    return true;
                }
            }
        }

        if (opsJsonPath != null && Files.exists(opsJsonPath)) {
            return isListedInOpsJson(lower, opsJsonPath);
        }
        return false;
    }

    public void close() {
        synchronized (ioLock) {
            if (sqliteConnection != null) {
                try {
                    sqliteConnection.close();
                } catch (SQLException ex) {
                    logger.log(Level.WARNING, "Failed to close online-mode verified registry SQLite connection", ex);
                } finally {
                    sqliteConnection = null;
                }
            }
        }
    }

    private boolean tryInitSqlite() {
        try {
            Class.forName("org.sqlite.JDBC");
        } catch (ClassNotFoundException ex) {
            logger.info("SQLite JDBC driver not present; using atomic JSON fallback for online-mode verified registry.");
            return false;
        }

        Path dbPath = dataDir.resolve(SQLITE_FILE).toAbsolutePath();
        Connection conn = null;
        try {
            conn = DriverManager.getConnection("jdbc:sqlite:" + dbPath);
            try (Statement st = conn.createStatement()) {
                st.execute("PRAGMA journal_mode=WAL");
                st.execute("PRAGMA synchronous=NORMAL");
                st.execute("PRAGMA busy_timeout=5000");
                st.execute(
                        "CREATE TABLE IF NOT EXISTS online_mode_registry ("
                                + "username_lower TEXT PRIMARY KEY NOT NULL, "
                                + "mojang_uuid TEXT NOT NULL, "
                                + "updated_at_ms INTEGER NOT NULL"
                                + ")"
                );
            }
            sqliteConnection = conn;
            return true;
        } catch (SQLException ex) {
            if (conn != null) {
                try {
                    conn.close();
                } catch (SQLException ignored) {
                    // Best-effort cleanup on failed init
                }
            }
            logger.log(
                    Level.WARNING,
                    "SQLite initialization failed; falling back to atomic JSON online-mode verified registry",
                    ex
            );
            return false;
        }
    }

    private boolean loadSqliteIntoCache() {
        if (sqliteConnection == null) {
            return false;
        }
        try (Statement st = sqliteConnection.createStatement();
             ResultSet rs = st.executeQuery("SELECT username_lower, mojang_uuid FROM online_mode_registry")) {
            while (rs.next()) {
                String lower = rs.getString(1);
                String uuidRaw = rs.getString(2);
                if (lower != null && !lower.isBlank() && uuidRaw != null) {
                    try {
                        cache.put(lower.toLowerCase(Locale.ROOT), UUID.fromString(uuidRaw));
                    } catch (IllegalArgumentException ignored) {
                        // Ignore malformed historical rows
                    }
                }
            }
            return true;
        } catch (SQLException ex) {
            logger.log(Level.WARNING, "Failed to preload online-mode verified registry from SQLite", ex);
            return false;
        }
    }

    private void migrateJsonIfPresent() {
        Path jsonPath = dataDir.resolve(JSON_FILE);
        if (!Files.isRegularFile(jsonPath)) {
            return;
        }
        Map<String, UUID> fromJson = readJsonMap(jsonPath);
        for (Map.Entry<String, UUID> entry : fromJson.entrySet()) {
            if (!cache.containsKey(entry.getKey())) {
                cache.put(entry.getKey(), entry.getValue());
                upsertSqlite(entry.getKey(), entry.getValue());
            }
        }
    }

    private void upsertSqlite(String lowerUsername, UUID mojangUuid) {
        String sql = "INSERT INTO online_mode_registry (username_lower, mojang_uuid, updated_at_ms) "
                + "VALUES (?, ?, ?) "
                + "ON CONFLICT(username_lower) DO UPDATE SET "
                + "mojang_uuid = excluded.mojang_uuid, "
                + "updated_at_ms = excluded.updated_at_ms";
        try (PreparedStatement ps = sqliteConnection.prepareStatement(sql)) {
            ps.setString(1, lowerUsername);
            ps.setString(2, mojangUuid.toString());
            ps.setLong(3, System.currentTimeMillis());
            ps.executeUpdate();
        } catch (SQLException ex) {
            logger.log(Level.WARNING, "SQLite upsert failed for online-mode verified registry; persisting JSON backup", ex);
            persistJsonAtomic();
        }
    }

    private UUID lookupSqliteOnMiss(String lowerUsername) {
        synchronized (ioLock) {
            if (useJsonFallback || sqliteConnection == null) {
                return null;
            }
            String sql = "SELECT mojang_uuid FROM online_mode_registry WHERE username_lower = ?";
            try (PreparedStatement ps = sqliteConnection.prepareStatement(sql)) {
                ps.setString(1, lowerUsername);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        UUID found = UUID.fromString(rs.getString(1));
                        cache.put(lowerUsername, found);
                        return found;
                    }
                }
            } catch (SQLException | IllegalArgumentException ex) {
                logger.log(Level.WARNING, "Failed to query online-mode verified registry SQLite", ex);
            }
            return null;
        }
    }

    private void loadJsonIntoCache() {
        Path jsonPath = dataDir.resolve(JSON_FILE);
        if (!Files.isRegularFile(jsonPath)) {
            return;
        }
        cache.putAll(readJsonMap(jsonPath));
    }

    private Map<String, UUID> readJsonMap(Path jsonPath) {
        Map<String, UUID> parsed = new LinkedHashMap<>();
        try {
            String raw = Files.readString(jsonPath, StandardCharsets.UTF_8);
            if (raw.isBlank()) {
                return parsed;
            }
            JsonElement root = JsonParser.parseString(raw);
            if (!root.isJsonObject()) {
                return parsed;
            }
            for (Map.Entry<String, JsonElement> entry : root.getAsJsonObject().entrySet()) {
                if (entry.getKey() != null && entry.getValue() != null && entry.getValue().isJsonPrimitive()) {
                    try {
                        parsed.put(
                                entry.getKey().trim().toLowerCase(Locale.ROOT),
                                UUID.fromString(entry.getValue().getAsString())
                        );
                    } catch (IllegalArgumentException ignored) {
                        // Skip malformed entries
                    }
                }
            }
        } catch (IOException | JsonParseException ex) {
            logger.log(Level.WARNING, "Failed to read online-mode verified registry JSON: " + jsonPath, ex);
        }
        return parsed;
    }

    private void persistJsonAtomic() {
        Map<String, String> serializable = new LinkedHashMap<>();
        for (Map.Entry<String, UUID> entry : cache.entrySet()) {
            serializable.put(entry.getKey(), entry.getValue().toString());
        }
        Path tmpPath = dataDir.resolve(JSON_TEMP_FILE);
        Path targetPath = dataDir.resolve(JSON_FILE);
        try {
            Files.createDirectories(dataDir);
            Files.writeString(tmpPath, gson.toJson(serializable), StandardCharsets.UTF_8);
            try {
                Files.move(tmpPath, targetPath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(tmpPath, targetPath, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException ex) {
            logger.log(Level.WARNING, "Failed to write online-mode verified registry JSON", ex);
        }
    }

    private boolean isListedInOpsJson(String lowerUsername, Path opsJsonPath) {
        Path normalizedPath = opsJsonPath.toAbsolutePath().normalize();
        synchronized (opsLock) {
            OpsSnapshot current = opsSnapshot;
            boolean hasCachedForPath = current != null && current.path().equals(normalizedPath);
            try {
                FileTime mtime = Files.getLastModifiedTime(normalizedPath);
                long size = Files.size(normalizedPath);
                if (hasCachedForPath
                        && Objects.equals(current.lastModifiedTime(), mtime)
                        && current.size() == size) {
                    return current.opNamesLower().contains(lowerUsername);
                }
                String content = Files.readString(normalizedPath, StandardCharsets.UTF_8);
                Set<String> parsed = parseOpsJsonNames(content);
                opsSnapshot = new OpsSnapshot(normalizedPath, mtime, size, parsed);
                return parsed.contains(lowerUsername);
            } catch (IOException | JsonParseException ex) {
                if (hasCachedForPath) {
                    logger.log(
                            Level.WARNING,
                            "Failed to refresh ops.json; using cached snapshot: " + normalizedPath,
                            ex
                    );
                    return current.opNamesLower().contains(lowerUsername);
                }
                logger.log(
                        Level.WARNING,
                        "Failed to inspect ops.json without cached snapshot; failing closed: " + normalizedPath,
                        ex
                );
                return true;
            }
        }
    }

    private static Set<String> parseOpsJsonNames(String content) {
        if (content.isBlank()) {
            return Set.of();
        }
        JsonElement root = JsonParser.parseString(content);
        if (!root.isJsonArray()) {
            throw new JsonParseException("ops.json root must be a JSON array");
        }
        Set<String> names = new HashSet<>();
        for (JsonElement element : root.getAsJsonArray()) {
            if (!element.isJsonObject()) {
                continue;
            }
            JsonObject obj = element.getAsJsonObject();
            JsonElement nameEl = obj.get("name");
            if (nameEl != null && nameEl.isJsonPrimitive()) {
                String opName = nameEl.getAsString();
                if (opName != null && !opName.isBlank()) {
                    names.add(opName.trim().toLowerCase(Locale.ROOT));
                }
            }
        }
        return names.isEmpty() ? Set.of() : Set.copyOf(names);
    }
}
