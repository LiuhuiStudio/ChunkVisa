package com.mrgratitudemc.chunkvisa.velocity;

import com.mrgratitudemc.chunkvisa.core.TicketWireCodec;
import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelDuplexHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelPipeline;
import io.netty.util.ReferenceCountUtil;
import io.netty.util.concurrent.ScheduledFuture;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * Netty {@link ChannelDuplexHandler} that performs a single-RTT Minecraft {@code LOGIN}
 * state cookie exchange (MC 1.20.5-26.4.1, protocol 766-779) strictly before Velocity's
 * {@code minecraft-decoder} handler.
 *
 * <p>Enforces strict pre-crypto size bounds, drains all requested cookie responses before
 * completing so zero stray {@code 0x04} packets reach {@code InitialLoginSessionHandler},
 * and guarantees PARANOID zero-leak {@link ByteBuf} release on every code path.
 */
public final class CookieLoginFrameHandler extends ChannelDuplexHandler {

    public static final String HANDLER_NAME = "chunkvisa-login-cookie";
    public static final String MINECRAFT_DECODER_NAME = "minecraft-decoder";
    public static final String MINECRAFT_ENCODER_NAME = "minecraft-encoder";
    public static final String FRAME_DECODER_NAME = "frame-decoder";
    public static final String FRAME_ENCODER_NAME = "frame-encoder";

    public static final int PACKET_ID_CLIENTBOUND_COOKIE_REQUEST = 0x05;
    public static final int PACKET_ID_SERVERBOUND_COOKIE_RESPONSE = 0x04;

    public static final long DEFAULT_TIMEOUT_MILLIS = 1500L;
    public static final long MIN_TIMEOUT_MILLIS = 200L;
    public static final long MAX_TIMEOUT_MILLIS = 5000L;
    public static final int MAX_COOKIE_KEYS = 32;
    public static final int MAX_COOKIE_KEY_CHARS = 128;
    public static final int MAX_MC_STRING_CHARS = 32767;

    public enum Status {
        MATCHED,
        NO_COOKIE,
        INVALID_SIZE,
        MULTIPLE_COOKIES,
        PROTOCOL_ERROR,
        TIMEOUT,
        CHANNEL_CLOSED
    }

    public record CookieExchangeResult(
            Status status,
            String matchedKey,
            byte[] payload,
            String errorDetail
    ) {
        public CookieExchangeResult {
            Objects.requireNonNull(status, "status");
            payload = payload == null ? null : Arrays.copyOf(payload, payload.length);
        }

        @Override
        public byte[] payload() {
            return payload == null ? null : Arrays.copyOf(payload, payload.length);
        }
    }

    private final List<String> orderedKeys;
    private final Set<String> expectedKeys;
    private final long timeoutMillis;
    private final Consumer<CookieExchangeResult> onComplete;
    private final AtomicBoolean finished = new AtomicBoolean(false);

    private ScheduledFuture<?> timeoutFuture;
    private String matchedKey;
    private byte[] matchedPayload;

    public CookieLoginFrameHandler(
            List<String> cookieKeys,
            long timeoutMillis,
            Consumer<CookieExchangeResult> onComplete
    ) {
        Objects.requireNonNull(cookieKeys, "cookieKeys");
        Objects.requireNonNull(onComplete, "onComplete");

        LinkedHashSet<String> deduplicated = new LinkedHashSet<>();
        for (String key : cookieKeys) {
            if (key != null && !key.isBlank()) {
                deduplicated.add(key);
            }
        }
        if (deduplicated.isEmpty() || deduplicated.size() > MAX_COOKIE_KEYS) {
            throw new IllegalArgumentException(
                    "cookieKeys count must be within [1, " + MAX_COOKIE_KEYS + "], got " + deduplicated.size()
            );
        }

        this.orderedKeys = new ArrayList<>(deduplicated);
        this.expectedKeys = new LinkedHashSet<>(deduplicated);
        this.timeoutMillis = Math.max(MIN_TIMEOUT_MILLIS, Math.min(MAX_TIMEOUT_MILLIS, timeoutMillis));
        this.onComplete = onComplete;
    }

    /**
     * Verifies that the target Netty pipeline has {@code minecraft-decoder} positioned strictly
     * after {@code frame-decoder}/{@code frame-encoder} (when present), strictly before
     * {@code minecraft-encoder} (when present), and without active encryption/compression.
     */
    public static boolean isPipelineReadyForInjection(ChannelPipeline pipeline) {
        if (pipeline == null) {
            return false;
        }
        List<String> names = pipeline.names();
        int mcDecoderIdx = names.indexOf(MINECRAFT_DECODER_NAME);
        if (mcDecoderIdx < 0) {
            return false;
        }
        int frameDecoderIdx = names.indexOf(FRAME_DECODER_NAME);
        if (frameDecoderIdx >= 0 && frameDecoderIdx >= mcDecoderIdx) {
            return false;
        }
        int frameEncoderIdx = names.indexOf(FRAME_ENCODER_NAME);
        if (frameEncoderIdx >= 0 && frameEncoderIdx >= mcDecoderIdx) {
            return false;
        }
        int mcEncoderIdx = names.indexOf(MINECRAFT_ENCODER_NAME);
        if (mcEncoderIdx >= 0 && mcEncoderIdx < mcDecoderIdx) {
            return false;
        }
        for (String name : names) {
            if (name.contains("cipher") || name.contains("compression")) {
                return false;
            }
        }
        return pipeline.get(HANDLER_NAME) == null;
    }

    @Override
    public void handlerAdded(ChannelHandlerContext ctx) {
        timeoutFuture = ctx.executor().schedule(
                () -> finish(ctx, new CookieExchangeResult(
                        Status.TIMEOUT,
                        null,
                        null,
                        "Timed out waiting for login cookie responses after " + timeoutMillis + "ms"
                )),
                timeoutMillis,
                TimeUnit.MILLISECONDS
        );

        for (String key : orderedKeys) {
            byte[] keyUtf8 = key.getBytes(StandardCharsets.UTF_8);
            ByteBuf buf = ctx.alloc().buffer(5 + 5 + keyUtf8.length);
            try {
                writeVarInt(buf, PACKET_ID_CLIENTBOUND_COOKIE_REQUEST);
                writeVarInt(buf, keyUtf8.length);
                buf.writeBytes(keyUtf8);
            } catch (Throwable ex) {
                ReferenceCountUtil.release(buf);
                finish(ctx, new CookieExchangeResult(
                        Status.PROTOCOL_ERROR,
                        null,
                        null,
                        "Failed to encode clientbound cookie request: " + ex.getMessage()
                ));
                return;
            }
            ctx.write(buf);
        }
        ctx.flush();
    }

    @Override
    public void channelRead(ChannelHandlerContext ctx, Object msg) {
        if (finished.get()) {
            ctx.fireChannelRead(msg);
            return;
        }
        if (!(msg instanceof ByteBuf buf)) {
            ctx.fireChannelRead(msg);
            return;
        }

        try {
            int packetId = readVarInt(buf);
            if (packetId != PACKET_ID_SERVERBOUND_COOKIE_RESPONSE) {
                finish(ctx, new CookieExchangeResult(
                        Status.PROTOCOL_ERROR,
                        null,
                        null,
                        "Unexpected login packet ID during cookie exchange: 0x" + Integer.toHexString(packetId)
                ));
                return;
            }

            String key = readMcString(buf, MAX_COOKIE_KEY_CHARS);
            if (!buf.isReadable(1)) {
                finish(ctx, new CookieExchangeResult(
                        Status.PROTOCOL_ERROR,
                        null,
                        null,
                        "Truncated serverbound cookie response payload flag"
                ));
                return;
            }
            boolean hasPayload = buf.readBoolean();

            if (!expectedKeys.remove(key)) {
                finish(ctx, new CookieExchangeResult(
                        Status.PROTOCOL_ERROR,
                        null,
                        null,
                        "Unexpected or duplicate cookie response key: " + key
                ));
                return;
            }

            if (hasPayload) {
                int payloadLen = readVarInt(buf);
                if (payloadLen == 0) {
                    if (buf.readableBytes() != 0) {
                        finish(ctx, new CookieExchangeResult(
                                Status.PROTOCOL_ERROR,
                                key,
                                null,
                                "Trailing bytes after wiped empty cookie response: " + buf.readableBytes()
                        ));
                        return;
                    }
                } else {
                    // Hard pre-crypto size check BEFORE any heap allocation
                    if (payloadLen < TicketWireCodec.MIN_WIRE_BYTES
                            || payloadLen > TicketWireCodec.MAX_WIRE_BYTES
                            || buf.readableBytes() != payloadLen) {
                        finish(ctx, new CookieExchangeResult(
                                Status.INVALID_SIZE,
                                key,
                                null,
                                "Invalid ticket wire size: declared=" + payloadLen + ", readable=" + buf.readableBytes()
                        ));
                        return;
                    }
                    if (matchedPayload != null) {
                        finish(ctx, new CookieExchangeResult(
                                Status.MULTIPLE_COOKIES,
                                key,
                                null,
                                "Multiple non-empty issuer cookies received during a single transfer"
                        ));
                        return;
                    }
                    byte[] payload = new byte[payloadLen];
                    buf.readBytes(payload);
                    matchedKey = key;
                    matchedPayload = payload;
                }
            } else {
                if (buf.readableBytes() != 0) {
                    finish(ctx, new CookieExchangeResult(
                            Status.PROTOCOL_ERROR,
                            key,
                            null,
                            "Trailing bytes after empty cookie response: " + buf.readableBytes()
                    ));
                    return;
                }
            }

            if (expectedKeys.isEmpty()) {
                if (matchedPayload != null) {
                    finish(ctx, new CookieExchangeResult(Status.MATCHED, matchedKey, matchedPayload, null));
                } else {
                    finish(ctx, new CookieExchangeResult(Status.NO_COOKIE, null, null, null));
                }
            }
        } catch (IllegalArgumentException | IndexOutOfBoundsException ex) {
            finish(ctx, new CookieExchangeResult(
                    Status.PROTOCOL_ERROR,
                    null,
                    null,
                    "Malformed serverbound cookie response frame: " + ex.getMessage()
            ));
        } finally {
            ReferenceCountUtil.release(buf);
        }
    }

    @Override
    public void channelInactive(ChannelHandlerContext ctx) throws Exception {
        finish(ctx, new CookieExchangeResult(
                Status.CHANNEL_CLOSED,
                null,
                null,
                "Channel became inactive during login cookie exchange"
        ));
        super.channelInactive(ctx);
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) throws Exception {
        finish(ctx, new CookieExchangeResult(
                Status.PROTOCOL_ERROR,
                null,
                null,
                "Pipeline exception during login cookie exchange: " + cause.getMessage()
        ));
        super.exceptionCaught(ctx, cause);
    }

    @Override
    public void handlerRemoved(ChannelHandlerContext ctx) {
        cancelTimeout();
        if (finished.compareAndSet(false, true)) {
            onComplete.accept(new CookieExchangeResult(
                    Status.CHANNEL_CLOSED,
                    null,
                    null,
                    "Handler removed before cookie exchange completed"
            ));
        }
    }

    private void finish(ChannelHandlerContext ctx, CookieExchangeResult result) {
        if (!finished.compareAndSet(false, true)) {
            return;
        }
        cancelTimeout();
        if (ctx != null) {
            ChannelPipeline pipeline = ctx.pipeline();
            if (pipeline != null && pipeline.context(this) != null) {
                try {
                    pipeline.remove(this);
                } catch (NoSuchElementException ignored) {
                    // Handler was already removed concurrently.
                }
            }
        }
        onComplete.accept(result);
    }

    private void cancelTimeout() {
        ScheduledFuture<?> future = this.timeoutFuture;
        if (future != null) {
            this.timeoutFuture = null;
            future.cancel(false);
        }
    }

    public static void writeVarInt(ByteBuf buf, int value) {
        int remaining = value;
        while ((remaining & ~0x7F) != 0) {
            buf.writeByte((remaining & 0x7F) | 0x80);
            remaining >>>= 7;
        }
        buf.writeByte(remaining);
    }

    public static int readVarInt(ByteBuf buf) {
        int value = 0;
        int shift = 0;
        for (int bytesRead = 0; bytesRead < 5; bytesRead++) {
            if (!buf.isReadable()) {
                throw new IllegalArgumentException("Truncated VarInt");
            }
            byte b = buf.readByte();
            if (bytesRead == 4 && (b & 0xF0) != 0) {
                throw new IllegalArgumentException("VarInt overflow or exceeds 5 bytes");
            }
            value |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) {
                return value;
            }
            shift += 7;
        }
        throw new IllegalArgumentException("VarInt exceeds 5 bytes");
    }

    public static void writeMcString(ByteBuf buf, String value) {
        Objects.requireNonNull(value, "value");
        byte[] utf8 = value.getBytes(StandardCharsets.UTF_8);
        writeVarInt(buf, utf8.length);
        buf.writeBytes(utf8);
    }

    public static String readMcString(ByteBuf buf, int maxChars) {
        if (maxChars < 0) {
            throw new IllegalArgumentException("maxChars must be non-negative");
        }
        int byteLen = readVarInt(buf);
        if (byteLen < 0 || byteLen > maxChars * 4) {
            throw new IllegalArgumentException("Minecraft string byte length out of range: " + byteLen);
        }
        if (buf.readableBytes() < byteLen) {
            throw new IllegalArgumentException(
                    "Truncated Minecraft string: declared=" + byteLen + ", readable=" + buf.readableBytes()
            );
        }
        byte[] bytes = new byte[byteLen];
        buf.readBytes(bytes);
        String decoded = new String(bytes, StandardCharsets.UTF_8);
        if (decoded.length() > maxChars) {
            throw new IllegalArgumentException(
                    "Minecraft string character length exceeds limit " + maxChars + ": " + decoded.length()
            );
        }
        return decoded;
    }
}
