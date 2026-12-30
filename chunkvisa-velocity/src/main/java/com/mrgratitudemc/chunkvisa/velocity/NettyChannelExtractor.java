package com.mrgratitudemc.chunkvisa.velocity;

import com.velocitypowered.api.proxy.InboundConnection;
import com.velocitypowered.api.proxy.config.ProxyConfig;
import com.velocitypowered.api.proxy.crypto.IdentifiedKey;
import io.netty.channel.Channel;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Zero-proxy-import reflective bridge for extracting the underlying Netty {@link Channel},
 * probing Velocity {@code accepts-transfers} configuration, and clearing mismatched
 * {@link IdentifiedKey} references when delegated session mode is explicitly active.
 *
 * <p>Compiles strictly against MIT {@code velocity-api} and Apache-2.0 Netty with zero
 * imports from {@code com.velocitypowered.proxy.*}.
 */
public final class NettyChannelExtractor {

    private static final int MAX_WALK_DEPTH = 4;
    private static final String[] FAST_CHAIN_THREE = {"delegate", "connection", "channel"};
    private static final String[] FAST_CHAIN_TWO = {"connection", "channel"};

    private static final ConcurrentHashMap<Class<?>, FieldChain> CHANNEL_CHAIN_CACHE = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<Class<?>, Optional<Method>> ACCEPTS_TRANSFERS_METHOD_CACHE =
            new ConcurrentHashMap<>();

    private NettyChannelExtractor() {
    }

    /**
     * Extracts the underlying Netty {@link Channel} from a Velocity {@link InboundConnection}.
     *
     * <p>Tries cached {@code MethodHandle} field chains first ({@code delegate -> connection -> channel}
     * and {@code connection -> channel}), falling back to a cycle-guarded bounded recursive field walk
     * (max depth 4) if Velocity's internal field names change.
     */
    public static Optional<Channel> extractChannel(InboundConnection connection) {
        if (connection == null) {
            return Optional.empty();
        }
        Class<?> rootClass = connection.getClass();
        FieldChain cached = CHANNEL_CHAIN_CACHE.get(rootClass);
        if (cached != null) {
            Channel channel = cached.invoke(connection);
            if (channel != null) {
                return Optional.of(channel);
            }
        }

        // Fast-path 1: delegate -> connection -> channel (LoginInboundConnection on Velocity 3.4.0)
        Optional<FieldChain> fastThree = tryResolveNamedChain(connection, FAST_CHAIN_THREE);
        if (fastThree.isPresent()) {
            FieldChain chain = fastThree.get();
            Channel channel = chain.invoke(connection);
            if (channel != null) {
                CHANNEL_CHAIN_CACHE.put(rootClass, chain);
                return Optional.of(channel);
            }
        }

        // Fast-path 2: connection -> channel (InitialInboundConnection / ConnectedPlayer)
        Optional<FieldChain> fastTwo = tryResolveNamedChain(connection, FAST_CHAIN_TWO);
        if (fastTwo.isPresent()) {
            FieldChain chain = fastTwo.get();
            Channel channel = chain.invoke(connection);
            if (channel != null) {
                CHANNEL_CHAIN_CACHE.put(rootClass, chain);
                return Optional.of(channel);
            }
        }

        // Fallback: bounded type-based recursive field walk (max depth 4, cycle-guarded)
        IdentityHashMap<Object, Boolean> visited = new IdentityHashMap<>();
        Deque<Field> path = new ArrayDeque<>();
        Channel found = findChannelRecursive(connection, 0, visited, path);
        if (found != null) {
            FieldChain discovered = FieldChain.fromFields(new ArrayList<>(path));
            if (discovered != null) {
                CHANNEL_CHAIN_CACHE.put(rootClass, discovered);
            }
            return Optional.of(found);
        }

        return Optional.empty();
    }

    /**
     * Probes Velocity's {@code ProxyConfig} for {@code isAcceptsTransfers()} without importing
     * any proxy-internal implementation class.
     */
    public static Optional<Boolean> probeAcceptsTransfers(ProxyConfig config) {
        if (config == null) {
            return Optional.empty();
        }
        Optional<Method> methodOpt = ACCEPTS_TRANSFERS_METHOD_CACHE.computeIfAbsent(
                config.getClass(),
                NettyChannelExtractor::resolveAcceptsTransfersMethod
        );
        if (methodOpt.isEmpty()) {
            return Optional.empty();
        }
        try {
            Object value = methodOpt.get().invoke(config);
            if (value instanceof Boolean boolVal) {
                return Optional.of(boolVal);
            }
        } catch (ReflectiveOperationException | RuntimeException ignored) {
            return Optional.empty();
        }
        return Optional.empty();
    }

    /**
     * Best-effort zero-import reflection helper that clears any {@link IdentifiedKey} field
     * held on the inbound connection (or its immediate {@code delegate}) when a verified
     * delegated session rewrites the player's offline profile identity.
     */
    public static void stripMismatchedIdentifiedKey(InboundConnection connection) {
        if (connection == null) {
            return;
        }
        IdentityHashMap<Object, Boolean> visited = new IdentityHashMap<>();
        clearIdentifiedKeyFields(connection, 0, visited);
    }

    private static Optional<FieldChain> tryResolveNamedChain(Object root, String[] fieldNames) {
        Object current = root;
        List<Field> resolvedFields = new ArrayList<>(fieldNames.length);
        for (String name : fieldNames) {
            if (current == null) {
                return Optional.empty();
            }
            Field field = findFieldByName(current.getClass(), name);
            if (field == null || !field.trySetAccessible()) {
                return Optional.empty();
            }
            resolvedFields.add(field);
            try {
                current = field.get(current);
            } catch (IllegalAccessException | RuntimeException ex) {
                return Optional.empty();
            }
            if (current instanceof Channel) {
                FieldChain chain = FieldChain.fromFields(resolvedFields);
                return Optional.ofNullable(chain);
            }
        }
        return Optional.empty();
    }

    private static Channel findChannelRecursive(
            Object target,
            int depth,
            IdentityHashMap<Object, Boolean> visited,
            Deque<Field> path
    ) {
        if (target == null || depth > MAX_WALK_DEPTH) {
            return null;
        }
        if (target instanceof Channel channel) {
            return channel;
        }
        if (depth == MAX_WALK_DEPTH || shouldSkipTraversal(target.getClass())) {
            return null;
        }
        if (visited.put(target, Boolean.TRUE) != null) {
            return null;
        }

        Class<?> cls = target.getClass();
        while (cls != null && cls != Object.class) {
            Field[] fields = cls.getDeclaredFields();
            for (Field field : fields) {
                if (Modifier.isStatic(field.getModifiers())) {
                    continue;
                }
                Class<?> fieldType = field.getType();
                if (fieldType.isPrimitive() || fieldType.isArray() || fieldType.isEnum()) {
                    continue;
                }
                if (!Channel.class.isAssignableFrom(fieldType) && shouldSkipTraversal(fieldType)) {
                    continue;
                }
                if (!field.trySetAccessible()) {
                    continue;
                }
                Object value;
                try {
                    value = field.get(target);
                } catch (IllegalAccessException | RuntimeException ex) {
                    continue;
                }
                if (value == null) {
                    continue;
                }
                path.addLast(field);
                if (value instanceof Channel channel) {
                    return channel;
                }
                Channel nested = findChannelRecursive(value, depth + 1, visited, path);
                if (nested != null) {
                    return nested;
                }
                path.removeLast();
            }
            cls = cls.getSuperclass();
        }
        return null;
    }

    private static void clearIdentifiedKeyFields(Object target, int depth, IdentityHashMap<Object, Boolean> visited) {
        if (target == null || depth > 2 || visited.put(target, Boolean.TRUE) != null) {
            return;
        }
        Class<?> cls = target.getClass();
        while (cls != null && cls != Object.class) {
            for (Field field : cls.getDeclaredFields()) {
                if (Modifier.isStatic(field.getModifiers())) {
                    continue;
                }
                Class<?> fieldType = field.getType();
                if (IdentifiedKey.class.isAssignableFrom(fieldType)) {
                    if (field.trySetAccessible()) {
                        try {
                            if (field.get(target) != null) {
                                field.set(target, null);
                            }
                        } catch (IllegalAccessException | RuntimeException ignored) {
                            // Best-effort strip only.
                        }
                    }
                    continue;
                }
                if (depth < 2 && ("delegate".equals(field.getName()) || "connection".equals(field.getName()))) {
                    if (field.trySetAccessible()) {
                        try {
                            Object nested = field.get(target);
                            if (nested != null && !shouldSkipTraversal(nested.getClass())) {
                                clearIdentifiedKeyFields(nested, depth + 1, visited);
                            }
                        } catch (IllegalAccessException | RuntimeException ignored) {
                            // Best-effort traversal only.
                        }
                    }
                }
            }
            cls = cls.getSuperclass();
        }
    }

    private static Field findFieldByName(Class<?> startClass, String name) {
        Class<?> cls = startClass;
        while (cls != null && cls != Object.class) {
            try {
                return cls.getDeclaredField(name);
            } catch (NoSuchFieldException ignored) {
                cls = cls.getSuperclass();
            }
        }
        return null;
    }

    private static Optional<Method> resolveAcceptsTransfersMethod(Class<?> configClass) {
        String[] candidates = {"isAcceptTransfers", "isAcceptsTransfers"};
        for (String methodName : candidates) {
            try {
                Method m = configClass.getMethod(methodName);
                m.trySetAccessible();
                return Optional.of(m);
            } catch (NoSuchMethodException ignored) {
                // Try next candidate or walk declared methods.
            }
        }
        Class<?> cls = configClass;
        while (cls != null && cls != Object.class) {
            for (String methodName : candidates) {
                try {
                    Method m = cls.getDeclaredMethod(methodName);
                    if (m.trySetAccessible()) {
                        return Optional.of(m);
                    }
                } catch (NoSuchMethodException ignored) {
                    // Keep searching superclass.
                }
            }
            cls = cls.getSuperclass();
        }
        return Optional.empty();
    }

    private static boolean shouldSkipTraversal(Class<?> cls) {
        if (cls.isPrimitive() || cls.isArray() || cls.isEnum()) {
            return true;
        }
        String name = cls.getName();
        return name.startsWith("java.")
                || name.startsWith("javax.")
                || name.startsWith("sun.")
                || name.startsWith("jdk.")
                || name.startsWith("org.slf4j.")
                || name.startsWith("net.kyori.");
    }

    private static final class FieldChain {
        private final MethodHandle[] getters;

        private FieldChain(MethodHandle[] getters) {
            this.getters = getters;
        }

        static FieldChain fromFields(List<Field> fields) {
            if (fields == null || fields.isEmpty()) {
                return null;
            }
            MethodHandles.Lookup lookup = MethodHandles.lookup();
            MethodHandle[] handles = new MethodHandle[fields.size()];
            for (int i = 0; i < fields.size(); i++) {
                Field f = fields.get(i);
                if (!f.trySetAccessible()) {
                    return null;
                }
                try {
                    handles[i] = lookup.unreflectGetter(f);
                } catch (IllegalAccessException ex) {
                    return null;
                }
            }
            return new FieldChain(handles);
        }

        Channel invoke(Object root) {
            Object current = root;
            for (MethodHandle getter : getters) {
                if (current == null) {
                    return null;
                }
                try {
                    current = getter.invoke(current);
                } catch (Throwable ex) {
                    return null;
                }
            }
            return current instanceof Channel channel ? channel : null;
        }
    }
}
