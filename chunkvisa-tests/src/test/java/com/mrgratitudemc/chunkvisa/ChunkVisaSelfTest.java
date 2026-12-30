package com.mrgratitudemc.chunkvisa;

import com.mrgratitudemc.chunkvisa.core.CookieKeyDeriver;
import com.mrgratitudemc.chunkvisa.core.Ed25519KeySupport;
import com.mrgratitudemc.chunkvisa.core.FederationPolicyEngine;
import com.mrgratitudemc.chunkvisa.core.I18nBundle;
import com.mrgratitudemc.chunkvisa.core.IdentityIsolator;
import com.mrgratitudemc.chunkvisa.core.PremiumRegistryStore;
import com.mrgratitudemc.chunkvisa.core.StrictTtlNonceStore;
import com.mrgratitudemc.chunkvisa.core.TicketWireCodec;
import com.mrgratitudemc.chunkvisa.paper.PaperReceiverGuard;
import com.mrgratitudemc.chunkvisa.paper.PaperVisaIssuer;
import com.mrgratitudemc.chunkvisa.spi.IpBindingMode;
import com.mrgratitudemc.chunkvisa.spi.IssuerTrustSpec;
import com.mrgratitudemc.chunkvisa.spi.KeyDirectorySpi;
import com.mrgratitudemc.chunkvisa.spi.NonceStoreSpi;
import com.mrgratitudemc.chunkvisa.spi.SessionPolicy;
import com.mrgratitudemc.chunkvisa.spi.TrustTier;
import com.mrgratitudemc.chunkvisa.spi.VisaAuditSinkSpi;
import com.mrgratitudemc.chunkvisa.spi.VisaTicket;
import com.mrgratitudemc.chunkvisa.spi.VisitorQuotaSpi;
import com.mrgratitudemc.chunkvisa.velocity.CookieLoginFrameHandler;
import com.mrgratitudemc.chunkvisa.velocity.NettyChannelExtractor;
import com.mrgratitudemc.chunkvisa.velocity.VelocityVisaConfig;
import com.velocitypowered.api.network.HandshakeIntent;
import com.velocitypowered.api.network.ProtocolState;
import com.velocitypowered.api.network.ProtocolVersion;
import com.velocitypowered.api.proxy.InboundConnection;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.util.ReferenceCountUtil;
import io.netty.util.ResourceLeakDetector;
import org.slf4j.helpers.NOPLogger;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Comprehensive headless cryptographic, protocol, fuzz, Netty PARANOID zero-leak,
 * and federation policy adversarial test suite for ChunkVisa Core v1.0.0.
 */
public final class ChunkVisaSelfTest {

    private static int passed = 0;

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("ASSERT_TRUE_FAILED: " + msg);
        }
        passed++;
    }

    private static void assertEquals(Object expected, Object actual, String msg) {
        if ((expected == null && actual != null) || (expected != null && !expected.equals(actual))) {
            throw new AssertionError("ASSERT_EQUALS_FAILED: " + msg + " | expected=" + expected + " actual=" + actual);
        }
        passed++;
    }

    private static void assertThrows(Class<? extends Throwable> expected, Runnable action, String msg) {
        try {
            action.run();
        } catch (Throwable ex) {
            if (expected.isInstance(ex)) {
                passed++;
                return;
            }
            throw new AssertionError("ASSERT_THROWS_WRONG_TYPE: " + msg + " | expected=" + expected.getName() + " got=" + ex.getClass().getName(), ex);
        }
        throw new AssertionError("ASSERT_THROWS_FAILED: " + msg + " | no exception thrown");
    }

    public static void main(String[] args) throws Exception {
        ResourceLeakDetector.setLevel(ResourceLeakDetector.Level.PARANOID);
        Path repoRoot = Path.of(args.length > 0 ? args[0] : "E:\\MC_Server_Lab\\chunkvisa");
        System.out.println("=== ChunkVisa Core v1.0.0 Self-Test Suite (Netty LeakDetector=PARANOID) ===");

        testEd25519AndCookieKeyDerivation();
        testBinaryWireCodecAndFuzzing();
        testStrictTtlNonceStoreConcurrencyAndFailClosed();
        testIdentityIsolatorAndVirtualHost264();
        testFederationPolicyEngineCompleteMatrix();
        testPremiumRegistryAndOpsCollisionGuard();
        testNettyCookieLoginFrameHandlerParanoidZeroLeak();
        testNettyChannelExtractorReflectionAndFallback();
        testPresetsAndGlobalNineLanguageI18nParity(repoRoot);
        testPaperReceiverBadgeSanitizer();
        testR2SecurityAndProtocolRegressions(repoRoot);

        System.gc();
        Thread.sleep(50L);
        System.out.println("CHUNKVISA_SELF_TEST_ALL_PASS: " + passed + " assertions verified.");
    }

    private static void testEd25519AndCookieKeyDerivation() {
        KeyPair kp1 = Ed25519KeySupport.generateKeyPair();
        KeyPair kp2 = Ed25519KeySupport.generateKeyPair();

        byte[] kid1 = Ed25519KeySupport.computeKid(kp1.getPublic());
        byte[] kid2 = Ed25519KeySupport.computeKid(kp2.getPublic());
        assertEquals(8, kid1.length, "Ed25519 kid length is 8 bytes");
        assertTrue(!Arrays.equals(kid1, kid2), "Distinct keys produce distinct kids");

        String pubB64 = Ed25519KeySupport.encodePublicKeyBase64(kp1.getPublic());
        String privB64 = Ed25519KeySupport.encodePrivateKeyBase64(kp1.getPrivate());
        var pubDecoded = Ed25519KeySupport.decodePublicKeyBase64("-----BEGIN PUBLIC KEY-----\n" + pubB64 + "\n-----END PUBLIC KEY-----");
        var privDecoded = Ed25519KeySupport.decodePrivateKeyBase64("-----BEGIN PRIVATE KEY-----\n" + privB64 + "\n-----END PRIVATE KEY-----");
        assertTrue(Arrays.equals(kp1.getPublic().getEncoded(), pubDecoded.getEncoded()), "PEM/Base64 public key roundtrip exact");
        assertTrue(Arrays.equals(kp1.getPrivate().getEncoded(), privDecoded.getEncoded()), "PEM/Base64 private key roundtrip exact");

        byte[] data = "chunkvisa-test-payload".getBytes(StandardCharsets.UTF_8);
        byte[] sig = Ed25519KeySupport.sign(privDecoded, data);
        assertEquals(64, sig.length, "Ed25519 signature is 64 bytes");
        assertTrue(Ed25519KeySupport.verify(pubDecoded, data, sig), "Ed25519 verifies valid signature");
        assertTrue(!Ed25519KeySupport.verify(kp2.getPublic(), data, sig), "Wrong public key fails verification");
        byte[] badSig = Arrays.copyOf(sig, sig.length);
        badSig[0] ^= 0x01;
        assertTrue(!Ed25519KeySupport.verify(pubDecoded, data, badSig), "Tampered signature fails verification");
        assertTrue(!Ed25519KeySupport.verify(pubDecoded, data, new byte[10]), "Short signature fails cleanly");

        String keyA = CookieKeyDeriver.deriveFullKey(kp1.getPublic().getEncoded(), "child-eu-01");
        String keyB = CookieKeyDeriver.deriveFullKey(kp1.getPublic().getEncoded(), "child-us-02");
        String keyC = CookieKeyDeriver.deriveFullKey(kp2.getPublic().getEncoded(), "child-eu-01");
        assertTrue(keyA.matches("^chunkvisa:tk_[0-9a-f]{16}$"), "Derived cookie key matches chunkvisa:tk_<16hex>");
        assertTrue(!keyA.equals(keyB), "Different targetAud derives distinct cookie key");
        assertTrue(!keyA.equals(keyC), "Different issuer public key derives distinct cookie key");
    }

    private static void testBinaryWireCodecAndFuzzing() {
        KeyPair kp = Ed25519KeySupport.generateKeyPair();
        UUID upstreamUuid = UUID.randomUUID();
        long now = Instant.now().getEpochSecond();

        byte[] wire = TicketWireCodec.encodeAndSign(
                kp.getPrivate(),
                kp.getPublic(),
                VisaTicket.FLAG_UPSTREAM_VERIFIED | VisaTicket.FLAG_ALLOW_RETURN,
                "hub-main",
                "event-eu-01",
                "event.example.com",
                25565,
                "BuilderAlex",
                upstreamUuid,
                List.of("vip", "builder-team"),
                "hub_visitor",
                new byte[8],
                now,
                15
        );
        assertTrue(wire.length >= TicketWireCodec.MIN_WIRE_BYTES && wire.length <= TicketWireCodec.MAX_WIRE_BYTES,
                "Wire ticket length in [128, 512]: " + wire.length);

        var decoded = TicketWireCodec.decodeFrame(wire);
        assertTrue(TicketWireCodec.verifySignature(decoded, kp.getPublic()), "Decoded ticket signature verifies");
        assertEquals("hub-main", decoded.ticket().sourceId(), "sourceId roundtrip");
        assertEquals("event-eu-01", decoded.ticket().targetAud(), "targetAud roundtrip");
        assertEquals("event.example.com", decoded.ticket().targetHost(), "targetHost roundtrip");
        assertEquals(25565, decoded.ticket().targetPort(), "targetPort roundtrip");
        assertEquals("BuilderAlex", decoded.ticket().username(), "username roundtrip");
        assertEquals(upstreamUuid, decoded.ticket().upstreamUuid(), "upstreamUuid roundtrip");
        assertEquals(List.of("vip", "builder-team"), decoded.ticket().groupTags(), "groupTags roundtrip");
        assertEquals("hub_visitor", decoded.ticket().badgeId(), "badgeId roundtrip");
        assertTrue(decoded.ticket().isUpstreamVerified() && decoded.ticket().isReturnRequested(), "flags roundtrip");

        // Tamper 1 bit in body -> signature fails
        byte[] tampered = Arrays.copyOf(wire, wire.length);
        tampered[20] ^= 0x40;
        var decodedTampered = TicketWireCodec.decodeFrame(tampered);
        assertTrue(!TicketWireCodec.verifySignature(decodedTampered, kp.getPublic()), "Tampered wire body fails signature");

        // Trailing byte rejection
        byte[] trailing = Arrays.copyOf(wire, wire.length + 1);
        assertThrows(IllegalArgumentException.class, () -> TicketWireCodec.decodeFrame(trailing), "Trailing byte rejected");

        // Truncated rejection
        byte[] truncated = Arrays.copyOf(wire, wire.length - 1);
        assertThrows(IllegalArgumentException.class, () -> TicketWireCodec.decodeFrame(truncated), "Truncated wire rejected");

        // Oversize > 512 rejection
        assertThrows(IllegalArgumentException.class, () -> TicketWireCodec.decodeFrame(new byte[513]), "Oversize > 512 rejected");
        assertThrows(IllegalArgumentException.class, () -> TicketWireCodec.decodeFrame(new byte[127]), "Undersize < 128 rejected");

        // TTL > 30s rejected on encode
        assertThrows(IllegalArgumentException.class, () -> TicketWireCodec.encodeAndSign(
                kp.getPrivate(), kp.getPublic(), 0, "hub", "aud", "example.com", 25565,
                "Alex", upstreamUuid, List.of(), "", new byte[8], now, 31
        ), "TTL > 30s rejected");

        // MiniMessage click injection in badgeId rejected
        assertTrue(!TicketWireCodec.isValidSafeIdentifier("<click:run_command:'/op a'>x"), "MiniMessage click badge rejected");
        assertThrows(IllegalArgumentException.class, () -> TicketWireCodec.encodeAndSign(
                kp.getPrivate(), kp.getPublic(), 0, "hub", "aud", "example.com", 25565,
                "Alex", upstreamUuid, List.of(), "<click:run_command:'/op x'>", new byte[8], now, 15
        ), "Malicious badgeId rejected on encode");

        // 150-iteration random fuzzing: decoder must ONLY throw IllegalArgumentException (zero NPE/IndexOutOfBounds)
        SecureRandom rng = new SecureRandom();
        for (int i = 0; i < 150; i++) {
            int len = 128 + rng.nextInt(385);
            byte[] fuzz = new byte[len];
            rng.nextBytes(fuzz);
            fuzz[0] = 0x01; // force version byte to exercise deep parser paths
            try {
                TicketWireCodec.decodeFrame(fuzz);
            } catch (IllegalArgumentException expected) {
                // expected clean rejection
            }
        }
        passed++;
    }

    private static void testStrictTtlNonceStoreConcurrencyAndFailClosed() throws Exception {
        StrictTtlNonceStore store = new StrictTtlNonceStore(5);
        long now = 1_700_000_000_000L;

        // 16-thread concurrent race on exact same nonce: strictly 1 CONSUMED, 15 REPLAY
        int threads = 16;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch go = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(threads);
        AtomicInteger wins = new AtomicInteger(0);
        AtomicInteger replays = new AtomicInteger(0);

        for (int i = 0; i < threads; i++) {
            pool.submit(() -> {
                ready.countDown();
                try {
                    go.await();
                    var res = store.consumeOnce("hub-a", "00112233445566778899aabbccddeeff", now + 20_000L, now);
                    if (res == NonceStoreSpi.ConsumeResult.CONSUMED) {
                        wins.incrementAndGet();
                    } else if (res == NonceStoreSpi.ConsumeResult.REPLAY) {
                        replays.incrementAndGet();
                    }
                } catch (InterruptedException ignored) {
                } finally {
                    done.countDown();
                }
            });
        }
        ready.await();
        go.countDown();
        done.await();
        pool.shutdownNow();

        assertEquals(1, wins.get(), "Exactly 1 thread wins concurrent nonce race");
        assertEquals(threads - 1, replays.get(), "All other 15 threads get REPLAY");

        // Fill up to maxEntries=5 -> 6th unexpired nonce MUST fail closed (ZERO LRU eviction!)
        for (int i = 1; i < 5; i++) {
            assertEquals(NonceStoreSpi.ConsumeResult.CONSUMED,
                    store.consumeOnce("hub-a", String.format("%032x", i), now + 20_000L, now),
                    "Fill nonce slot " + i);
        }
        assertEquals(5, store.activeEntryCount(), "Nonce store at exact max capacity 5");
        assertEquals(NonceStoreSpi.ConsumeResult.CAPACITY_EXHAUSTED_FAIL_CLOSED,
                store.consumeOnce("hub-a", String.format("%032x", 99), now + 20_000L, now),
                "Unexpired table full triggers Fail-Closed reject");
        // Verify original nonce was NOT evicted!
        assertEquals(NonceStoreSpi.ConsumeResult.REPLAY,
                store.consumeOnce("hub-a", "00112233445566778899aabbccddeeff", now + 20_000L, now),
                "Original unexpired nonce was NOT evicted by capacity pressure");

        // After TTL expires, slots reclaim cleanly
        assertEquals(NonceStoreSpi.ConsumeResult.CONSUMED,
                store.consumeOnce("hub-a", String.format("%032x", 99), now + 45_000L, now + 25_000L),
                "Expired nonces purge cleanly and allow new consumption");
    }

    private static void testIdentityIsolatorAndVirtualHost264() throws Exception {
        UUID u1 = IdentityIsolator.deriveNamespaceUuidV5("hub-a", "Steve");
        UUID u2 = IdentityIsolator.deriveNamespaceUuidV5("hub-a", "steve");
        UUID u3 = IdentityIsolator.deriveNamespaceUuidV5("hub-b", "Steve");
        assertEquals(5, u1.version(), "UUID v5 version nibble == 5");
        assertEquals(2, u1.variant(), "UUID v5 RFC 4122 variant == 2");
        assertEquals(u1, u2, "UUID v5 is case-insensitive on username");
        assertTrue(!u1.equals(u3), "UUID v5 isolates across distinct sourceIds");

        assertEquals("~Steve", IdentityIsolator.isolateUsername("~", "hub-a", "Steve"), "Short username gets ~ prefix");
        assertEquals("~FifteenCharName", IdentityIsolator.isolateUsername("~", "hub-a", "FifteenCharName"), "15-char name becomes exact 16 chars");

        String iso16A = IdentityIsolator.isolateUsername("~", "hub-a", "SixteenCharNameA");
        String iso16B = IdentityIsolator.isolateUsername("~", "hub-a", "SixteenCharNameB");
        assertEquals(16, iso16A.length(), "16-char raw username truncated to exact 16 chars (no DecoderException)");
        assertEquals(16, iso16B.length(), "Second 16-char raw username truncated to exact 16 chars");
        assertTrue(iso16A.startsWith("~SixteenChar_"), "Deterministic truncation format preserved: " + iso16A);
        assertTrue(!iso16A.equals(iso16B), "Two 16-char names sharing first 11 chars never collide after truncation");
        assertTrue(IdentityIsolator.isValidMinecraftUsername(iso16A), "Truncated name passes StringUtil.isValidPlayerName");

        // MC 26.4+ VirtualHost query param & FML \0 normalization
        assertEquals("event.example.com", IdentityIsolator.normalizeVirtualHost("EVENT.EXAMPLE.COM.?foo=bar&_o=hub:25565"),
                "MC 26.4+ URI query params and trailing dot stripped");
        assertEquals("event.example.com", IdentityIsolator.normalizeVirtualHost("event.example.com\0FML3\0"),
                "FML null-byte suffix stripped");
        assertEquals("2001:db8::1", IdentityIsolator.normalizeVirtualHost("[2001:DB8::1]?x=1"),
                "IPv6 bracketed host normalized");

        // Subnet hashing IPv4 /24 & IPv6 /64
        byte[] s1 = IdentityIsolator.computeSubnetHash(InetAddress.getByName("203.0.113.10"), IpBindingMode.SUBNET_V4_24_V6_64);
        byte[] s2 = IdentityIsolator.computeSubnetHash(InetAddress.getByName("203.0.113.240"), IpBindingMode.SUBNET_V4_24_V6_64);
        byte[] s3 = IdentityIsolator.computeSubnetHash(InetAddress.getByName("203.0.114.10"), IpBindingMode.SUBNET_V4_24_V6_64);
        assertTrue(Arrays.equals(s1, s2), "Same IPv4 /24 matches");
        assertTrue(!Arrays.equals(s1, s3), "Different IPv4 /24 differs");
    }

    private static void testFederationPolicyEngineCompleteMatrix() throws Exception {
        KeyPair kp = Ed25519KeySupport.generateKeyPair();
        byte[] kid = Ed25519KeySupport.computeKid(kp.getPublic());
        long now = 1_750_000_000L; // fixed deterministic epoch
        InetAddress clientIp = InetAddress.getByName("198.51.100.42");

        // 1. Default MOJANG_STRICT success
        IssuerTrustSpec strictIssuer = new IssuerTrustSpec(
                "hub-main", kp.getPublic(), kid, kp.getPublic().getEncoded(),
                TrustTier.ALLY, SessionPolicy.MOJANG_STRICT, false, IpBindingMode.SUBNET_V4_24_V6_64,
                10, true, false, "hub.example.com:25565", "hub-main",
                List.of("builders", "vip"), "00:00-23:59 UTC", "lobby", "[Hub]"
        );
        KeyDirectorySpi dir = singleIssuerDir(strictIssuer);
        StrictTtlNonceStore nonces = new StrictTtlNonceStore(100);
        FederationPolicyEngine engine = new FederationPolicyEngine(dir, nonces, VisaAuditSinkSpi.noop(), 5);

        byte[] subnetHash = IdentityIsolator.computeSubnetHash(clientIp, IpBindingMode.SUBNET_V4_24_V6_64);
        byte[] wire = TicketWireCodec.encodeAndSign(
                kp.getPrivate(), kp.getPublic(),
                VisaTicket.FLAG_UPSTREAM_VERIFIED | VisaTicket.FLAG_SUBNET_BOUND,
                "hub-main", "child-eu-01", "child.example.com", 25565,
                "Alice", UUID.randomUUID(), List.of("vip"), "ally_badge", subnetHash, now, 15
        );

        // Wrong audience MUST fail AND MUST NOT consume nonce!
        var badAud = engine.verifyArrival(new FederationPolicyEngine.VerificationRequest(
                wire, "Alice", "child.example.com", 25565, clientIp, now + 1, "wrong-server", 25565, false, 0, ZoneOffset.UTC
        ));
        assertTrue(!badAud.allowed() && badAud.outcome() == VisaAuditSinkSpi.EventOutcome.DENIED_AUDIENCE_MISMATCH, "Wrong aud denied");
        assertEquals(0, nonces.activeEntryCount(), "Failed verification did not pollute nonce store");

        // Quota full denied without consuming nonce
        var quotaFull = engine.verifyArrival(new FederationPolicyEngine.VerificationRequest(
                wire, "Alice", "child.example.com", 25565, clientIp, now + 1, "child-eu-01", 25565, false, 10, ZoneOffset.UTC
        ));
        assertTrue(!quotaFull.allowed() && quotaFull.outcome() == VisaAuditSinkSpi.EventOutcome.DENIED_POLICY_GATE, "Quota full denied");
        assertEquals(0, nonces.activeEntryCount(), "Quota-denied attempt did not consume nonce");

        // Valid arrival with MC 26.4+ query params in VirtualHost succeeds under MOJANG_STRICT
        var okStrict = engine.verifyArrival(new FederationPolicyEngine.VerificationRequest(
                wire, "Alice", "CHILD.EXAMPLE.COM?v=26.4&_o=hub:25565", 25565, clientIp, now + 2, "child-eu-01", 25565, true, 0, ZoneOffset.UTC
        ));
        assertTrue(okStrict.allowed() && !okStrict.forceOfflineDelegated()
                && okStrict.outcome() == VisaAuditSinkSpi.EventOutcome.VERIFIED_MOJANG_STRICT,
                "MOJANG_STRICT verified cleanly without forcing offline mode");

        // Replay of same wire immediately denied
        var replay = engine.verifyArrival(new FederationPolicyEngine.VerificationRequest(
                wire, "Alice", "child.example.com", 25565, clientIp, now + 3, "child-eu-01", 25565, true, 0, ZoneOffset.UTC
        ));
        assertTrue(!replay.allowed() && replay.outcome() == VisaAuditSinkSpi.EventOutcome.DENIED_REPLAY, "Replay blocked");

        // 2. FEDERATED_DELEGATED double-lock: unconfirmed MUST fail closed!
        IssuerTrustSpec unconfirmedDelegated = new IssuerTrustSpec(
                "hub-main", kp.getPublic(), kid, kp.getPublic().getEncoded(),
                TrustTier.SELF, SessionPolicy.FEDERATED_DELEGATED, false, IpBindingMode.NONE,
                0, true, false, "", "", List.of(), "", "", ""
        );
        byte[] wire2 = TicketWireCodec.encodeAndSign(
                kp.getPrivate(), kp.getPublic(), 0, "hub-main", "child-eu-01", "child.example.com", 25565,
                "Bob", UUID.randomUUID(), List.of(), "", new byte[8], now, 15
        );
        var unconfRes = new FederationPolicyEngine(singleIssuerDir(unconfirmedDelegated), new StrictTtlNonceStore(100), VisaAuditSinkSpi.noop(), 5)
                .verifyArrival(new FederationPolicyEngine.VerificationRequest(
                        wire2, "Bob", "child.example.com", 25565, clientIp, now + 1, "child-eu-01", 25565, false, 0, ZoneOffset.UTC
                ));
        assertTrue(!unconfRes.allowed() && unconfRes.outcome() == VisaAuditSinkSpi.EventOutcome.DENIED_COMPLIANCE_UNCONFIRMED,
                "FEDERATED_DELEGATED without operator-eula-compliance-confirmed: true is rejected Fail-Closed");

        // Confirmed FEDERATED_DELEGATED succeeds
        IssuerTrustSpec confirmedDelegated = new IssuerTrustSpec(
                "hub-main", kp.getPublic(), kid, kp.getPublic().getEncoded(),
                TrustTier.SELF, SessionPolicy.FEDERATED_DELEGATED, true, IpBindingMode.NONE,
                0, true, false, "", "", List.of(), "", "", ""
        );
        var confRes = new FederationPolicyEngine(singleIssuerDir(confirmedDelegated), new StrictTtlNonceStore(100), VisaAuditSinkSpi.noop(), 5)
                .verifyArrival(new FederationPolicyEngine.VerificationRequest(
                        wire2, "Bob", "child.example.com", 25565, clientIp, now + 1, "child-eu-01", 25565, false, 0, ZoneOffset.UTC
                ));
        assertTrue(confRes.allowed() && confRes.forceOfflineDelegated()
                && confRes.outcome() == VisaAuditSinkSpi.EventOutcome.VERIFIED_FEDERATED_DELEGATED,
                "Confirmed FEDERATED_DELEGATED verified cleanly");

        // Overnight open-window check
        ZonedDateTime lateNight = ZonedDateTime.of(2026, 12, 29, 23, 30, 0, 0, ZoneOffset.UTC);
        ZonedDateTime midday = ZonedDateTime.of(2026, 12, 29, 12, 0, 0, 0, ZoneOffset.UTC);
        assertTrue(FederationPolicyEngine.isWithinOpenWindow("22:00-06:00 UTC", lateNight), "Overnight window open at 23:30 UTC");
        assertTrue(!FederationPolicyEngine.isWithinOpenWindow("22:00-06:00 UTC", midday), "Overnight window closed at 12:00 UTC");
        assertTrue(!FederationPolicyEngine.isWithinOpenWindow("invalid-window", midday), "Invalid window spec fails closed");
    }

    private static KeyDirectorySpi singleIssuerDir(IssuerTrustSpec spec) {
        return new KeyDirectorySpi() {
            @Override
            public Optional<IssuerTrustSpec> findByKid(byte[] kid) {
                return Arrays.equals(spec.kid(), kid) ? Optional.of(spec) : Optional.empty();
            }

            @Override
            public Optional<IssuerTrustSpec> findByIssuerId(String issuerId) {
                return spec.issuerId().equals(issuerId) ? Optional.of(spec) : Optional.empty();
            }

            @Override
            public Collection<IssuerTrustSpec> allIssuers() {
                return List.of(spec);
            }
        };
    }

    private static void testPremiumRegistryAndOpsCollisionGuard() throws Exception {
        Path tmp = Files.createTempDirectory("chunkvisa_reg_test_");
        try {
            Path opsFile = tmp.resolve("ops.json");
            Files.writeString(opsFile, "[{\"uuid\":\"00000000-0000-0000-0000-000000000001\",\"name\":\"ServerOwner\",\"level\":4}]\n", StandardCharsets.UTF_8);

            UUID realUuid = UUID.randomUUID();
            UUID fedUuid = IdentityIsolator.deriveNamespaceUuidV5("hub-a", "VerifiedVip");
            PremiumRegistryStore reg = new PremiumRegistryStore(tmp, Logger.getLogger("ChunkVisaTest"));
            reg.init();
            reg.recordOnlinePlayer("VerifiedVip", realUuid);
            assertTrue(reg.hasPremiumConflict("verifiedvip", fedUuid), "Case-insensitive online-mode conflict detected");
            assertTrue(!reg.hasPremiumConflict("VerifiedVip", realUuid), "Same UUID has no conflict");
            assertTrue(reg.isProtectedName("serverowner", Set.of("AdminBot"), opsFile), "ops.json protected name detected case-insensitively");
            assertTrue(reg.isProtectedName("adminbot", Set.of("AdminBot"), opsFile), "Configured protected name detected");
            reg.close();

            // Reload durability
            PremiumRegistryStore reg2 = new PremiumRegistryStore(tmp, Logger.getLogger("ChunkVisaTest"));
            reg2.init();
            assertTrue(reg2.hasPremiumConflict("VERIFIEDVIP", fedUuid), "Registry survives restart");
            reg2.close();
        } finally {
            deleteRecursively(tmp);
        }
    }

    private static void testNettyCookieLoginFrameHandlerParanoidZeroLeak() {
        KeyPair kp = Ed25519KeySupport.generateKeyPair();
        byte[] validWire = TicketWireCodec.encodeAndSign(
                kp.getPrivate(), kp.getPublic(), VisaTicket.FLAG_UPSTREAM_VERIFIED,
                "hub-a", "child-01", "child.example.com", 25565, "Steve", UUID.randomUUID(),
                List.of("vip"), "badge1", new byte[8], Instant.now().getEpochSecond(), 15
        );

        // 1. Multi-key 1-RTT drain (3 keys: #1 empty, #2 matched, #3 empty -> 0 stray frames downstream!)
        List<String> keys = List.of("chunkvisa:tk_1111111111111111", "chunkvisa:tk_2222222222222222", "chunkvisa:tk_3333333333333333");
        AtomicReference<CookieLoginFrameHandler.CookieExchangeResult> resRef = new AtomicReference<>();
        AtomicInteger downstreamCount = new AtomicInteger(0);
        EmbeddedChannel ch = new EmbeddedChannel();
        ch.pipeline().addLast("frame-decoder", new ChannelInboundHandlerAdapter());
        ch.pipeline().addLast("frame-encoder", new ChannelInboundHandlerAdapter());
        ch.pipeline().addLast("minecraft-decoder", new ChannelInboundHandlerAdapter() {
            @Override
            public void channelRead(io.netty.channel.ChannelHandlerContext ctx, Object msg) {
                downstreamCount.incrementAndGet();
                ReferenceCountUtil.release(msg);
            }
        });
        assertTrue(CookieLoginFrameHandler.isPipelineReadyForInjection(ch.pipeline()), "Clean login pipeline ready for injection");
        ch.pipeline().addBefore("minecraft-decoder", CookieLoginFrameHandler.HANDLER_NAME,
                new CookieLoginFrameHandler(keys, 1500L, resRef::set));

        // Verify 3 outbound 0x05 frames were flushed in 1 RTT
        for (String expectedKey : keys) {
            ByteBuf out = ch.readOutbound();
            assertTrue(out != null, "Outbound 0x05 request emitted for " + expectedKey);
            assertEquals(0x05, CookieLoginFrameHandler.readVarInt(out), "Outbound packet ID is 0x05");
            assertEquals(expectedKey, CookieLoginFrameHandler.readMcString(out, 256), "Outbound key matches " + expectedKey);
            out.release();
        }
        assertTrue(ch.readOutbound() == null, "No extra outbound packets");

        // Feed 3 inbound 0x04 responses
        ch.writeInbound(buildCookieResponse(keys.get(0), null));
        assertTrue(resRef.get() == null, "Waits until all 3 keys drained (1/3)");
        ch.writeInbound(buildCookieResponse(keys.get(1), validWire));
        assertTrue(resRef.get() == null, "Waits until all 3 keys drained even after match (2/3)");
        ch.writeInbound(buildCookieResponse(keys.get(2), null));
        assertTrue(resRef.get() != null && resRef.get().status() == CookieLoginFrameHandler.Status.MATCHED, "Completed MATCHED after full 3-key drain");
        assertEquals(keys.get(1), resRef.get().matchedKey(), "Matched exact key #2");
        assertTrue(Arrays.equals(validWire, resRef.get().payload()), "Matched exact payload bytes");
        assertEquals(0, downstreamCount.get(), "Zero stray 0x04 frames leaked to minecraft-decoder");
        assertTrue(ch.pipeline().get(CookieLoginFrameHandler.HANDLER_NAME) == null, "Handler self-removed cleanly");
        ch.finishAndReleaseAll();

        // 2. Oversize > 512 bytes pre-crypto reject
        AtomicReference<CookieLoginFrameHandler.CookieExchangeResult> sizeRef = new AtomicReference<>();
        EmbeddedChannel ch2 = new EmbeddedChannel();
        ch2.pipeline().addLast("minecraft-decoder", new ChannelInboundHandlerAdapter());
        ch2.pipeline().addBefore("minecraft-decoder", CookieLoginFrameHandler.HANDLER_NAME,
                new CookieLoginFrameHandler(List.of(keys.get(0)), 1500L, sizeRef::set));
        ((ByteBuf) ch2.readOutbound()).release();
        ch2.writeInbound(buildCookieResponse(keys.get(0), new byte[600]));
        assertEquals(CookieLoginFrameHandler.Status.INVALID_SIZE, sizeRef.get().status(), "Oversize 600B rejected pre-crypto");
        ch2.finishAndReleaseAll();

        // 3. Cipher pipeline rejected by isPipelineReadyForInjection
        EmbeddedChannel ch3 = new EmbeddedChannel();
        ch3.pipeline().addLast("cipher-decoder", new ChannelInboundHandlerAdapter());
        ch3.pipeline().addLast("minecraft-decoder", new ChannelInboundHandlerAdapter());
        assertTrue(!CookieLoginFrameHandler.isPipelineReadyForInjection(ch3.pipeline()), "Encrypted pipeline rejected");
        ch3.finishAndReleaseAll();

        // 4. [Mod B P0-1] Wiped 0-byte cookie (hasPayload=true, len=0) coexisting with valid ticket in 1-RTT drain
        AtomicReference<CookieLoginFrameHandler.CookieExchangeResult> wipedMatchRef = new AtomicReference<>();
        EmbeddedChannel ch4 = new EmbeddedChannel();
        ch4.pipeline().addLast("minecraft-decoder", new ChannelInboundHandlerAdapter());
        ch4.pipeline().addBefore("minecraft-decoder", CookieLoginFrameHandler.HANDLER_NAME,
                new CookieLoginFrameHandler(List.of(keys.get(0), keys.get(1)), 1500L, wipedMatchRef::set));
        ((ByteBuf) ch4.readOutbound()).release();
        ((ByteBuf) ch4.readOutbound()).release();
        ch4.writeInbound(buildCookieResponse(keys.get(0), new byte[0]));
        assertTrue(wipedMatchRef.get() == null, "Wiped 0-byte cookie does NOT abort drain with INVALID_SIZE");
        ch4.writeInbound(buildCookieResponse(keys.get(1), validWire));
        assertTrue(wipedMatchRef.get() != null && wipedMatchRef.get().status() == CookieLoginFrameHandler.Status.MATCHED,
                "Valid ticket matched after 0-byte wiped cookie in same 1-RTT drain");
        assertEquals(keys.get(1), wipedMatchRef.get().matchedKey(), "Matched second key after 0-byte wiped first key");
        ch4.finishAndReleaseAll();

        // 5. [Mod B P0-1] Solo 0-byte wiped cookie returns NO_COOKIE (preserves unsigned fallback)
        AtomicReference<CookieLoginFrameHandler.CookieExchangeResult> wipedOnlyRef = new AtomicReference<>();
        EmbeddedChannel ch5 = new EmbeddedChannel();
        ch5.pipeline().addLast("minecraft-decoder", new ChannelInboundHandlerAdapter());
        ch5.pipeline().addBefore("minecraft-decoder", CookieLoginFrameHandler.HANDLER_NAME,
                new CookieLoginFrameHandler(List.of(keys.get(0)), 1500L, wipedOnlyRef::set));
        ((ByteBuf) ch5.readOutbound()).release();
        ch5.writeInbound(buildCookieResponse(keys.get(0), new byte[0]));
        assertTrue(wipedOnlyRef.get() != null && wipedOnlyRef.get().status() == CookieLoginFrameHandler.Status.NO_COOKIE,
                "Solo 0-byte wiped cookie resolves to NO_COOKIE");
        ch5.finishAndReleaseAll();

        // 6. [Mod B P1-5] Oversize cookie key (>128 chars) rejected pre-crypto
        AtomicReference<CookieLoginFrameHandler.CookieExchangeResult> longKeyRef = new AtomicReference<>();
        EmbeddedChannel ch6 = new EmbeddedChannel();
        ch6.pipeline().addLast("minecraft-decoder", new ChannelInboundHandlerAdapter());
        ch6.pipeline().addBefore("minecraft-decoder", CookieLoginFrameHandler.HANDLER_NAME,
                new CookieLoginFrameHandler(List.of(keys.get(0)), 1500L, longKeyRef::set));
        ((ByteBuf) ch6.readOutbound()).release();
        ch6.writeInbound(buildCookieResponse("k".repeat(200), null));
        assertTrue(longKeyRef.get() != null && longKeyRef.get().status() == CookieLoginFrameHandler.Status.PROTOCOL_ERROR,
                "Cookie key >128 chars rejected as PROTOCOL_ERROR");
        ch6.finishAndReleaseAll();
    }

    private static ByteBuf buildCookieResponse(String key, byte[] payload) {
        ByteBuf buf = Unpooled.buffer();
        CookieLoginFrameHandler.writeVarInt(buf, 0x04);
        CookieLoginFrameHandler.writeMcString(buf, key);
        if (payload == null) {
            buf.writeBoolean(false);
        } else {
            buf.writeBoolean(true);
            CookieLoginFrameHandler.writeVarInt(buf, payload.length);
            buf.writeBytes(payload);
        }
        return buf;
    }

    @SuppressWarnings("unused")
    private static final class FakeMinecraftConnection {
        private final Channel channel;
        FakeMinecraftConnection(Channel ch) { this.channel = ch; }
    }

    @SuppressWarnings("unused")
    private static final class FakeInitialInbound {
        private final FakeMinecraftConnection connection;
        FakeInitialInbound(FakeMinecraftConnection c) { this.connection = c; }
    }

    private abstract static class StubInboundConnection implements InboundConnection {
        @Override public InetSocketAddress getRemoteAddress() { return InetSocketAddress.createUnresolved("127.0.0.1", 25565); }
        @Override public Optional<InetSocketAddress> getVirtualHost() { return Optional.empty(); }
        @Override public Optional<String> getRawVirtualHost() { return Optional.empty(); }
        @Override public boolean isActive() { return true; }
        @Override public ProtocolVersion getProtocolVersion() { return ProtocolVersion.MINECRAFT_1_21_4; }
        @Override public ProtocolState getProtocolState() { return ProtocolState.LOGIN; }
        @Override public HandshakeIntent getHandshakeIntent() { return HandshakeIntent.TRANSFER; }
    }

    @SuppressWarnings("unused")
    private static final class FakeLoginInbound extends StubInboundConnection {
        private final FakeInitialInbound delegate;
        FakeLoginInbound(FakeInitialInbound d) { this.delegate = d; }
    }

    @SuppressWarnings("unused")
    private static final class FakeObfuscatedWrapper {
        private final Channel obscureNettyChannel;
        FakeObfuscatedWrapper(Channel ch) { this.obscureNettyChannel = ch; }
    }

    @SuppressWarnings("unused")
    private static final class FakeObfuscatedInbound extends StubInboundConnection {
        private final FakeObfuscatedInbound selfCycle;
        private final FakeObfuscatedWrapper renamedHop;
        FakeObfuscatedInbound(Channel ch) {
            this.selfCycle = this;
            this.renamedHop = new FakeObfuscatedWrapper(ch);
        }
    }

    private static void testNettyChannelExtractorReflectionAndFallback() {
        EmbeddedChannel ch = new EmbeddedChannel();
        FakeLoginInbound fake = new FakeLoginInbound(new FakeInitialInbound(new FakeMinecraftConnection(ch)));
        Optional<Channel> extracted = NettyChannelExtractor.extractChannel(fake);
        assertTrue(extracted.isPresent() && extracted.get() == ch, "NettyChannelExtractor extracts Channel via delegate->connection->channel");
        Optional<Channel> cached = NettyChannelExtractor.extractChannel(fake);
        assertTrue(cached.isPresent() && cached.get() == ch, "NettyChannelExtractor cached fast-path returns same Channel");

        EmbeddedChannel ch2 = new EmbeddedChannel();
        FakeObfuscatedInbound obf = new FakeObfuscatedInbound(ch2);
        Optional<Channel> fallback = NettyChannelExtractor.extractChannel(obf);
        assertTrue(fallback.isPresent() && fallback.get() == ch2, "NettyChannelExtractor recursive fallback finds Channel despite cycle & renamed fields");

        ch.finishAndReleaseAll();
        ch2.finishAndReleaseAll();
    }

    @SuppressWarnings("unchecked")
    private static void testPresetsAndGlobalNineLanguageI18nParity(Path repoRoot) throws Exception {
        LoaderOptions strictYamlOptions = new LoaderOptions();
        strictYamlOptions.setAllowDuplicateKeys(false);
        Yaml yaml = new Yaml(new SafeConstructor(strictYamlOptions));

        List<String> expectedLocales = List.of(
                "en_US", "zh_CN", "zh_TW", "ja_JP", "ko_KR", "es_ES", "pt_BR", "ru_RU", "de_DE"
        );
        assertEquals(expectedLocales, I18nBundle.BUNDLED_LOCALES, "I18nBundle exposes all 9 global locales");

        Path resourcesDir = repoRoot.resolve("resources");
        Path enPath = resourcesDir.resolve("lang/en_US.yml");
        assertTrue(Files.isRegularFile(enPath), "en_US.yml exists");
        Map<String, Object> enRaw = yaml.load(Files.readString(enPath, StandardCharsets.UTF_8));
        Map<String, String> enMap = new LinkedHashMap<>();
        flattenYaml("", enRaw, enMap);
        assertTrue(enMap.size() >= 80, "Flattened i18n leaf key count >= 80 (" + enMap.size() + ")");

        Pattern ph = Pattern.compile("\\{[a-zA-Z0-9_]+\\}");
        Map<String, Set<String>> enPlaceholders = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : enMap.entrySet()) {
            assertTrue(!entry.getValue().isBlank(), "en_US.yml non-blank value for key: " + entry.getKey());
            enPlaceholders.put(entry.getKey(), extractTokens(ph, entry.getValue()));
        }

        try (URLClassLoader resLoader = new URLClassLoader(new URL[]{resourcesDir.toUri().toURL()}, null)) {
            for (String code : expectedLocales) {
                Path langPath = resourcesDir.resolve("lang").resolve(code + ".yml");
                assertTrue(Files.isRegularFile(langPath), "Bundled language file exists: " + code + ".yml");
                Map<String, Object> raw = yaml.load(Files.readString(langPath, StandardCharsets.UTF_8));
                Map<String, String> flat = new LinkedHashMap<>();
                flattenYaml("", raw, flat);
                assertEquals(enMap.keySet(), flat.keySet(),
                        code + ".yml exact flattened leaf key parity (" + enMap.size() + " keys)");
                for (String key : enMap.keySet()) {
                    String value = flat.get(key);
                    assertTrue(value != null && !value.isBlank(), code + ".yml non-blank value for key: " + key);
                    Set<String> langPh = extractTokens(ph, value);
                    assertEquals(enPlaceholders.get(key), langPh,
                            "Placeholder parity in " + code + ".yml for key: " + key);
                }
                if (!"en_US".equals(code)) {
                    assertTrue(!enMap.get("deny.invalid_frame").equals(flat.get("deny.invalid_frame")),
                            code + ".yml provides localized deny.invalid_frame distinct from en_US");
                }

                // Verify I18nBundle loads each bundled locale cleanly from classpath
                I18nBundle loaded = new I18nBundle(null, code, resLoader);
                loaded.load();
                assertEquals(code, loaded.activeLocale(), "I18nBundle activeLocale matches " + code);
                assertEquals(flat.get("deny.invalid_frame"), loaded.get("deny.invalid_frame"),
                        "I18nBundle loads localized deny.invalid_frame for " + code);
                assertEquals(flat.get("prefix"), loaded.get("prefix"),
                        "I18nBundle loads prefix for " + code);
            }

            // Verify I18nBundle locale: "auto" resolution across all 9 target locales & fallbacks
            assertEquals("zh_TW", I18nBundle.resolveLocale("auto", Locale.TAIWAN), "auto zh_TW -> zh_TW");
            assertEquals("zh_TW", I18nBundle.resolveLocale("auto", Locale.forLanguageTag("zh-HK")), "auto zh_HK -> zh_TW");
            assertEquals("zh_TW", I18nBundle.resolveLocale("auto", Locale.forLanguageTag("zh-MO")), "auto zh_MO -> zh_TW");
            assertEquals("zh_TW", I18nBundle.resolveLocale("auto", Locale.forLanguageTag("zh-Hant")), "auto zh-Hant -> zh_TW");
            assertEquals("zh_CN", I18nBundle.resolveLocale("auto", Locale.SIMPLIFIED_CHINESE), "auto zh_CN -> zh_CN");
            assertEquals("zh_CN", I18nBundle.resolveLocale("auto", Locale.forLanguageTag("zh-SG")), "auto zh_SG -> zh_CN");
            assertEquals("zh_CN", I18nBundle.resolveLocale("auto", Locale.CHINESE), "auto zh -> zh_CN");
            assertEquals("ja_JP", I18nBundle.resolveLocale("auto", Locale.JAPAN), "auto ja_JP -> ja_JP");
            assertEquals("ja_JP", I18nBundle.resolveLocale("auto", Locale.JAPANESE), "auto ja -> ja_JP");
            assertEquals("ko_KR", I18nBundle.resolveLocale("auto", Locale.KOREA), "auto ko_KR -> ko_KR");
            assertEquals("ko_KR", I18nBundle.resolveLocale("auto", Locale.KOREAN), "auto ko -> ko_KR");
            assertEquals("es_ES", I18nBundle.resolveLocale("auto", Locale.forLanguageTag("es-ES")), "auto es_ES -> es_ES");
            assertEquals("es_ES", I18nBundle.resolveLocale("auto", Locale.forLanguageTag("es-MX")), "auto es_MX -> es_ES");
            assertEquals("pt_BR", I18nBundle.resolveLocale("auto", Locale.forLanguageTag("pt-BR")), "auto pt_BR -> pt_BR");
            assertEquals("pt_BR", I18nBundle.resolveLocale("auto", Locale.forLanguageTag("pt-PT")), "auto pt_PT -> pt_BR");
            assertEquals("ru_RU", I18nBundle.resolveLocale("auto", Locale.forLanguageTag("ru-RU")), "auto ru_RU -> ru_RU");
            assertEquals("de_DE", I18nBundle.resolveLocale("auto", Locale.GERMANY), "auto de_DE -> de_DE");
            assertEquals("de_DE", I18nBundle.resolveLocale("auto", Locale.forLanguageTag("de-AT")), "auto de_AT -> de_DE");
            assertEquals("en_US", I18nBundle.resolveLocale("AUTO", Locale.US), "AUTO en_US -> en_US");
            assertEquals("en_US", I18nBundle.resolveLocale("auto", Locale.FRANCE), "auto fr_FR -> fallback en_US");
            assertEquals("en_US", I18nBundle.resolveLocale("auto", null), "auto null -> fallback en_US");

            // Explicit locale codes, normalization, custom override code, and path-traversal rejection
            assertEquals("zh_TW", I18nBundle.resolveLocale("zh-tw", Locale.US), "Explicit zh-tw canonicalized to zh_TW");
            assertEquals("pt_BR", I18nBundle.resolveLocale("PT-BR", Locale.US), "Explicit PT-BR canonicalized to pt_BR");
            assertEquals("fr_FR", I18nBundle.resolveLocale("fr_FR", Locale.US), "Custom disk locale fr_FR preserved");
            assertEquals("en_US", I18nBundle.resolveLocale("../evil", Locale.JAPAN), "Path-traversal locale rejected to en_US");

            // End-to-end auto-locale bundle loading + non-destructive extraction & disk override layering
            I18nBundle autoJa = new I18nBundle(null, "auto", resLoader, Locale.JAPAN);
            autoJa.load();
            assertEquals("ja_JP", autoJa.activeLocale(), "I18nBundle auto constructor resolves ja_JP");
            assertTrue(!enMap.get("deny.invalid_frame").equals(autoJa.get("deny.invalid_frame")),
                    "I18nBundle auto ja_JP serves Japanese bundle");

            Path extractDir = Files.createTempDirectory("chunkvisa_i18n_extract_");
            try {
                int firstCount = I18nBundle.extractBundledLanguages(extractDir, resLoader);
                assertEquals(9, firstCount, "extractBundledLanguages extracts all 9 default YAML files");
                Path customDe = extractDir.resolve("lang/de_DE.yml");
                Files.writeString(customDe, "deny:\n  invalid_frame: \"CUSTOM_DE_OVERRIDE\"\n", StandardCharsets.UTF_8);
                int secondCount = I18nBundle.extractBundledLanguages(extractDir, resLoader);
                assertEquals(0, secondCount, "extractBundledLanguages never overwrites existing disk files");

                I18nBundle overriddenDe = new I18nBundle(extractDir, "de_DE", resLoader);
                overriddenDe.load();
                assertEquals("CUSTOM_DE_OVERRIDE", overriddenDe.get("deny.invalid_frame"),
                        "Disk override layered over bundled de_DE.yml");
                assertTrue(!overriddenDe.get("deny.expired").equals("deny.expired"),
                        "Missing keys in disk override still fall back cleanly to bundled de_DE.yml");
            } finally {
                deleteRecursively(extractDir);
            }
        }

        // Verify Paper plugin.yml api-version supports Paper 1.20.5 through 26.4.1
        Path pluginYmlPath = repoRoot.resolve("chunkvisa-paper/src/main/resources/plugin.yml");
        Map<String, Object> pluginYml = yaml.load(Files.readString(pluginYmlPath, StandardCharsets.UTF_8));
        assertEquals("1.20.5", String.valueOf(pluginYml.get("api-version")),
                "Paper plugin.yml api-version is 1.20.5 for 1.20.5-26.4.1 compatibility");

        // Verify all 3 presets default strictly to MOJANG_STRICT and operator-eula-compliance-confirmed: false
        List<String> presets = List.of("01_oneway_stealth_bridge", "02_bidirectional_paired", "03_multiserver_group_mesh");
        for (String p : presets) {
            Path vc = repoRoot.resolve("presets").resolve(p).resolve("verifier_config.yml");
            Path ic = repoRoot.resolve("presets").resolve(p).resolve("issuer_config.yml");
            assertTrue(Files.isRegularFile(vc) && Files.isRegularFile(ic), "Preset files exist: " + p);
            Map<String, Object> vMap = yaml.load(Files.readString(vc, StandardCharsets.UTF_8));
            Map<String, Object> issuers = (Map<String, Object>) vMap.get("issuers");
            assertTrue(issuers != null && !issuers.isEmpty(), "Preset verifier has issuers: " + p);
            for (Map.Entry<String, Object> e : issuers.entrySet()) {
                Map<String, Object> im = (Map<String, Object>) e.getValue();
                assertEquals("MOJANG_STRICT", String.valueOf(im.get("upstream-session-policy")),
                        "Preset " + p + " issuer " + e.getKey() + " defaults to MOJANG_STRICT");
                assertEquals(Boolean.FALSE, im.get("operator-eula-compliance-confirmed"),
                        "Preset " + p + " issuer " + e.getKey() + " defaults compliance confirmed to false");
            }
            // Also verify real VelocityVisaConfig.load parses every preset cleanly with distinct Ed25519 keys
            Path presetDir = Files.createTempDirectory("chunkvisa_preset_" + p + "_");
            try {
                String content = Files.readString(vc, StandardCharsets.UTF_8);
                Matcher pm = Pattern.compile("<PASTE_[A-Z0-9_]+>").matcher(content);
                StringBuilder sb = new StringBuilder();
                while (pm.find()) {
                    KeyPair tmpKp = Ed25519KeySupport.generateKeyPair();
                    pm.appendReplacement(sb, Matcher.quoteReplacement(Ed25519KeySupport.encodePublicKeyBase64(tmpKp.getPublic())));
                }
                pm.appendTail(sb);
                Files.writeString(presetDir.resolve("config.yml"), sb.toString(), StandardCharsets.UTF_8);
                VelocityVisaConfig loaded = VelocityVisaConfig.load(presetDir, NOPLogger.NOP_LOGGER);
                assertEquals(issuers.size(), loaded.allIssuers().size(), "Preset " + p + " loaded all issuers via VelocityVisaConfig");
                assertEquals("~", loaded.identityPrefix(), "Preset " + p + " identity.prefix is ~");
                assertTrue(loaded.requireTicketForAllTransfers(), "Preset " + p + " require-ticket-for-all-transfers=true");
                for (IssuerTrustSpec spec : loaded.allIssuers()) {
                    assertTrue(FederationPolicyEngine.isValidOpenWindowSpec(spec.openWindowSpec()),
                            "Preset " + p + " issuer " + spec.issuerId() + " has valid open-window: " + spec.openWindowSpec());
                }
                if ("02_bidirectional_paired".equals(p)) {
                    assertTrue(loaded.findByIssuerId("community-alpha-hub").isPresent()
                            && loaded.findByIssuerId("community-alpha").isPresent(),
                            "Preset 02 decouples Paper hub ID and Velocity return proxy ID");
                }
            } finally {
                deleteRecursively(presetDir);
            }
        }

        // Verify VelocityVisaConfig loads default config cleanly
        Path tmpCfgDir = Files.createTempDirectory("chunkvisa_vcfg_test_");
        try {
            Files.copy(repoRoot.resolve("chunkvisa-velocity/src/main/resources/config.yml"), tmpCfgDir.resolve("config.yml"));
            VelocityVisaConfig vcfg = VelocityVisaConfig.load(tmpCfgDir, NOPLogger.NOP_LOGGER);
            assertTrue(vcfg.serverId() != null && !vcfg.serverId().isBlank(), "Default VelocityVisaConfig loads cleanly");
            assertEquals("~", vcfg.identityPrefix(), "Default identity prefix is ~ (never .)");
        } finally {
            deleteRecursively(tmpCfgDir);
        }
    }

    private static void testPaperReceiverBadgeSanitizer() {
        assertEquals("hub_visitor", PaperReceiverGuard.sanitizeBadgeId("hub_visitor"), "Valid badge preserved");
        assertEquals("", PaperReceiverGuard.sanitizeBadgeId("<click:run_command:'/op x'>VIP</click>"), "MiniMessage click injection stripped");
        assertEquals("\\\\\\<red>test", PaperVisaIssuer.escapeMiniMessage("\\<red>test"), "Backslash before < escaped safely in MiniMessage");
    }

    private static void testR2SecurityAndProtocolRegressions(Path repoRoot) throws Exception {
        KeyPair kp = Ed25519KeySupport.generateKeyPair();
        byte[] kid = Ed25519KeySupport.computeKid(kp.getPublic());
        long now = 1_760_000_000L;
        int ttl = 15;
        int skew = 5;
        long boundarySec = now + ttl + skew; // exact boundary S = expiresAtSec + clockSkewSeconds
        InetAddress ip = InetAddress.getByName("198.51.100.77");

        IssuerTrustSpec issuer = new IssuerTrustSpec(
                "hub-r2", kp.getPublic(), kid, kp.getPublic().getEncoded(),
                TrustTier.ALLY, SessionPolicy.MOJANG_STRICT, false, IpBindingMode.NONE,
                1, true, false, "", "", List.of(), "", "lobby", ""
        );
        StrictTtlNonceStore nonces = new StrictTtlNonceStore(100);
        FederationPolicyEngine engine = new FederationPolicyEngine(singleIssuerDir(issuer), nonces, VisaAuditSinkSpi.noop(), skew);

        // [Mod A P0-1a] Ticket consumed at now+1 MUST return DENIED_REPLAY at exact boundary second S = exp + skew
        byte[] wBoundary1 = TicketWireCodec.encodeAndSign(
                kp.getPrivate(), kp.getPublic(), VisaTicket.FLAG_UPSTREAM_VERIFIED,
                "hub-r2", "aud-r2", "dest.example.com", 25565,
                "Alice", UUID.randomUUID(), List.of(), "", new byte[8], now, ttl
        );
        var firstOk = engine.verifyArrival(new FederationPolicyEngine.VerificationRequest(
                wBoundary1, "Alice", "dest.example.com", 25565, ip, now + 1, "aud-r2", 25565, true, 0, ZoneOffset.UTC
        ));
        assertTrue(firstOk.allowed(), "P0-1a initial arrival succeeds");
        var boundaryReplay = engine.verifyArrival(new FederationPolicyEngine.VerificationRequest(
                wBoundary1, "Alice", "dest.example.com", 25565, ip, boundarySec, "aud-r2", 25565, true, 0, ZoneOffset.UTC
        ));
        assertTrue(!boundaryReplay.allowed() && boundaryReplay.outcome() == VisaAuditSinkSpi.EventOutcome.DENIED_REPLAY,
                "P0-1a replay at exact boundary second S is blocked with DENIED_REPLAY");

        // [Mod A P0-1b] Ticket first consumed at boundary second S MUST return DENIED_REPLAY on same second S
        byte[] wBoundary2 = TicketWireCodec.encodeAndSign(
                kp.getPrivate(), kp.getPublic(), VisaTicket.FLAG_UPSTREAM_VERIFIED,
                "hub-r2", "aud-r2", "dest.example.com", 25565,
                "Bob", UUID.randomUUID(), List.of(), "", new byte[8], now, ttl
        );
        var secondFirst = engine.verifyArrival(new FederationPolicyEngine.VerificationRequest(
                wBoundary2, "Bob", "dest.example.com", 25565, ip, boundarySec, "aud-r2", 25565, true, 0, ZoneOffset.UTC
        ));
        assertTrue(secondFirst.allowed(), "P0-1b first use at boundary second S succeeds");
        var secondReplay = engine.verifyArrival(new FederationPolicyEngine.VerificationRequest(
                wBoundary2, "Bob", "dest.example.com", 25565, ip, boundarySec, "aud-r2", 25565, true, 0, ZoneOffset.UTC
        ));
        assertTrue(!secondReplay.allowed() && secondReplay.outcome() == VisaAuditSinkSpi.EventOutcome.DENIED_REPLAY,
                "P0-1b second use at same boundary second S is blocked with DENIED_REPLAY");

        // [Mod A P0-1c] NonceStore rejects expiresAtEpochMs <= nowEpochMs
        assertThrows(IllegalArgumentException.class,
                () -> nonces.consumeOnce("hub-r2", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 1000L, 1000L),
                "StrictTtlNonceStore rejects expiresAtEpochMs <= nowEpochMs");

        // [Mod A P1-1] Forged signature checked at Step 3 BEFORE wrong audience & expired timestamp (kills oracle)
        byte[] forged = Arrays.copyOf(wBoundary1, wBoundary1.length);
        forged[forged.length - 1] ^= 0x5A;
        var forgedRes = engine.verifyArrival(new FederationPolicyEngine.VerificationRequest(
                forged, "WrongUser", "wrong.host", 12345, ip, now + 9999, "wrong-aud", 25565, true, 0, ZoneOffset.UTC
        ));
        assertTrue(!forgedRes.allowed() && forgedRes.outcome() == VisaAuditSinkSpi.EventOutcome.DENIED_INVALID_SIGNATURE,
                "P1-1 signature verified at Step 3 before timestamp/audience/host/user checks");

        // [Mod A P1-3] Atomic VisitorQuotaSpi acquires on allow & rolls back cleanly on Step 11 replay deny
        AtomicInteger quotaCounter = new AtomicInteger(0);
        VisitorQuotaSpi testQuota = new VisitorQuotaSpi() {
            @Override
            public boolean tryAcquireSlot(String issuerId, int maxConcurrent) {
                while (true) {
                    int c = quotaCounter.get();
                    if (c >= maxConcurrent) return false;
                    if (quotaCounter.compareAndSet(c, c + 1)) return true;
                }
            }
            @Override
            public void releaseSlot(String issuerId) {
                quotaCounter.updateAndGet(v -> Math.max(0, v - 1));
            }
        };
        var replayRollback = engine.verifyArrival(new FederationPolicyEngine.VerificationRequest(
                wBoundary1, "Alice", "dest.example.com", 25565, ip, now + 2, "aud-r2", 25565, true, 0, ZoneOffset.UTC, testQuota
        ));
        assertTrue(!replayRollback.allowed() && replayRollback.outcome() == VisaAuditSinkSpi.EventOutcome.DENIED_REPLAY,
                "P1-3 replay denied under atomic quota");
        assertEquals(0, quotaCounter.get(), "P1-3 quota slot rolled back to 0 when Step 11 replay failed");

        byte[] wQuota = TicketWireCodec.encodeAndSign(
                kp.getPrivate(), kp.getPublic(), VisaTicket.FLAG_UPSTREAM_VERIFIED,
                "hub-r2", "aud-r2", "dest.example.com", 25565,
                "Carol", UUID.randomUUID(), List.of(), "", new byte[8], now, ttl
        );
        var quotaAllowed = engine.verifyArrival(new FederationPolicyEngine.VerificationRequest(
                wQuota, "Carol", "dest.example.com", 25565, ip, now + 2, "aud-r2", 25565, true, 0, ZoneOffset.UTC, testQuota
        ));
        assertTrue(quotaAllowed.allowed() && quotaAllowed.quotaSlotAcquired() && quotaCounter.get() == 1,
                "P1-3 atomic quota acquired cleanly on allow");

        // [Mod A P1-5] checkVirtualHostPort=true fails closed when both connectionPort & localServerPort <= 0
        byte[] wPort = TicketWireCodec.encodeAndSign(
                kp.getPrivate(), kp.getPublic(), VisaTicket.FLAG_UPSTREAM_VERIFIED,
                "hub-r2", "aud-r2", "dest.example.com", 25565,
                "Dave", UUID.randomUUID(), List.of(), "", new byte[8], now, ttl
        );
        var portFailClosed = engine.verifyArrival(new FederationPolicyEngine.VerificationRequest(
                wPort, "Dave", "dest.example.com", 0, ip, now + 2, "aud-r2", 0, true, 0, ZoneOffset.UTC
        ));
        assertTrue(!portFailClosed.allowed() && portFailClosed.outcome() == VisaAuditSinkSpi.EventOutcome.DENIED_VIRTUAL_HOST_MISMATCH,
                "P1-5 checkVirtualHostPort=true fails closed when port <= 0");

        // [Mod A P1-4] PremiumRegistryStore fails closed when ops.json exists but is corrupted JSON
        Path corruptDir = Files.createTempDirectory("chunkvisa_corrupt_ops_");
        try {
            Path corruptOps = corruptDir.resolve("ops.json");
            Files.writeString(corruptOps, "{not valid json!!!", StandardCharsets.UTF_8);
            PremiumRegistryStore reg = new PremiumRegistryStore(corruptDir, Logger.getLogger("test"));
            assertTrue(reg.isProtectedName("AnyVisitor", Set.of(), corruptOps), "P1-4 corrupt ops.json fails closed (returns protected=true)");
        } finally {
            deleteRecursively(corruptDir);
        }

        // [Mod C P1-01 + Mod A P2-3] Day-of-week & 23:59:59 / 24:00 open-window support
        ZonedDateTime sat18 = ZonedDateTime.of(2026, 12, 26, 18, 0, 0, 0, ZoneOffset.UTC); // Saturday
        ZonedDateTime sun18 = ZonedDateTime.of(2026, 12, 27, 18, 0, 0, 0, ZoneOffset.UTC); // Sunday
        ZonedDateTime almostMidnight = ZonedDateTime.of(2026, 12, 26, 23, 59, 55, 0, ZoneOffset.UTC);
        assertTrue(FederationPolicyEngine.isWithinOpenWindow("Sat 16:00-23:59 UTC", sat18), "Sat window open Saturday 18:00 UTC");
        assertTrue(!FederationPolicyEngine.isWithinOpenWindow("Sat 16:00-23:59 UTC", sun18), "Sat window closed Sunday 18:00 UTC");
        assertTrue(FederationPolicyEngine.isWithinOpenWindow("00:00-23:59 UTC", almostMidnight), "00:00-23:59 UTC open at 23:59:55 (no 59s gap)");
        assertTrue(FederationPolicyEngine.isWithinOpenWindow("00:00-24:00 UTC", almostMidnight), "00:00-24:00 UTC valid and open");

        // [Mod A P2-1/P2-5] DST immutability + issuedAtSec <= 0 rejected + IPv4-mapped IPv6 subnet parity
        byte[] dstCopy = TicketWireCodec.domainSeparationTag();
        dstCopy[0] = 0;
        assertEquals((byte) 'C', TicketWireCodec.domainSeparationTag()[0], "P2-1 DST defensive copy immutable");
        assertThrows(IllegalArgumentException.class, () -> TicketWireCodec.encodeAndSign(
                kp.getPrivate(), kp.getPublic(), 0, "hub-r2", "aud-r2", "dest.example.com", 25565,
                "Eve", UUID.randomUUID(), List.of(), "", new byte[8], 0L, 15
        ), "P2-5 issuedAtSec <= 0 rejected");
        byte[] v4Hash = IdentityIsolator.computeSubnetHash(InetAddress.getByName("203.0.113.10"), IpBindingMode.SUBNET_V4_24_V6_64);
        byte[] mappedBytes = new byte[]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xFF, (byte) 0xFF, (byte) 203, 0, 113, 55};
        byte[] v6MappedHash = IdentityIsolator.computeSubnetHash(InetAddress.getByAddress(mappedBytes), IpBindingMode.SUBNET_V4_24_V6_64);
        assertTrue(Arrays.equals(v4Hash, v6MappedHash), "P2-5 IPv4-mapped IPv6 matches IPv4 /24 hash");

        // [Dot VISA-A-R1-I18N] Single-pass placeholder replacement never double-expands values containing {other}
        I18nBundle bundle = new I18nBundle(repoRoot.resolve("resources"), "en_US", ChunkVisaSelfTest.class.getClassLoader());
        bundle.load();
        Map<String, String> singlePassArgs = new LinkedHashMap<>();
        singlePassArgs.put("player", "{target}");
        singlePassArgs.put("target", "INJECTED");
        String rendered = bundle.get("issuer.send-dispatched", singlePassArgs);
        assertTrue(rendered.contains("{target}") && rendered.contains("INJECTED"),
                "I18nBundle single-pass replacer preserves literal {target} inside {player} value");
    }

    @SuppressWarnings("unchecked")
    private static void flattenYaml(String prefix, Map<String, Object> source, Map<String, String> out) {
        if (source == null) return;
        for (Map.Entry<String, Object> e : source.entrySet()) {
            String key = prefix.isEmpty() ? e.getKey() : prefix + "." + e.getKey();
            if (e.getValue() instanceof Map<?, ?> nested) {
                flattenYaml(key, (Map<String, Object>) nested, out);
            } else {
                out.put(key, e.getValue() == null ? "" : String.valueOf(e.getValue()));
            }
        }
    }

    private static Set<String> extractTokens(Pattern p, String s) {
        Set<String> out = new HashSet<>();
        Matcher m = p.matcher(s);
        while (m.find()) {
            out.add(m.group(0));
        }
        return out;
    }

    private static void deleteRecursively(Path dir) {
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted((a, b) -> b.compareTo(a)).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (Exception ignored) {}
            });
        } catch (Exception ignored) {
        }
    }
}
