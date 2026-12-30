package com.mrgratitudemc.chunkvisa.core;

import com.mrgratitudemc.chunkvisa.spi.IpBindingMode;
import com.mrgratitudemc.chunkvisa.spi.IssuerTrustSpec;
import com.mrgratitudemc.chunkvisa.spi.KeyDirectorySpi;
import com.mrgratitudemc.chunkvisa.spi.NonceStoreSpi;
import com.mrgratitudemc.chunkvisa.spi.SessionPolicy;
import com.mrgratitudemc.chunkvisa.spi.VisaAuditSinkSpi;
import com.mrgratitudemc.chunkvisa.spi.VisaAuditSinkSpi.EventOutcome;
import com.mrgratitudemc.chunkvisa.spi.VisaTicket;
import com.mrgratitudemc.chunkvisa.spi.VisitorQuotaSpi;

import java.net.InetAddress;
import java.security.MessageDigest;
import java.time.DayOfWeek;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Deterministic verification and policy evaluation engine for incoming federated transfers.
 *
 * <p>Cryptographic verification runs immediately after issuer lookup, and all binding and
 * policy checks execute before one-time nonce consumption so invalid or forged packets
 * cannot probe policy state or poison the replay store.
 */
public final class FederationPolicyEngine {

    private static final EnumSet<DayOfWeek> ALL_DAYS = EnumSet.allOf(DayOfWeek.class);

    public record VerificationRequest(
            byte[] wireBytes,
            String connectionUsername,
            String rawVirtualHost,
            int connectionPort,
            InetAddress remoteAddress,
            long nowEpochSec,
            String localServerId,
            int localServerPort,
            boolean checkVirtualHostPort,
            int currentVisitorsForIssuer,
            ZoneId clockZone,
            VisitorQuotaSpi visitorQuotaSpi
    ) {
        public VerificationRequest(
                byte[] wireBytes,
                String connectionUsername,
                String rawVirtualHost,
                int connectionPort,
                InetAddress remoteAddress,
                long nowEpochSec,
                String localServerId,
                int localServerPort,
                boolean checkVirtualHostPort,
                int currentVisitorsForIssuer,
                ZoneId clockZone
        ) {
            this(
                    wireBytes,
                    connectionUsername,
                    rawVirtualHost,
                    connectionPort,
                    remoteAddress,
                    nowEpochSec,
                    localServerId,
                    localServerPort,
                    checkVirtualHostPort,
                    currentVisitorsForIssuer,
                    clockZone,
                    null
            );
        }
    }

    public record VerificationDecision(
            boolean allowed,
            VisaAuditSinkSpi.EventOutcome outcome,
            String denyReasonKey,
            VisaTicket ticket,
            IssuerTrustSpec issuer,
            boolean forceOfflineDelegated,
            boolean quotaSlotAcquired
    ) {
        public VerificationDecision(
                boolean allowed,
                VisaAuditSinkSpi.EventOutcome outcome,
                String denyReasonKey,
                VisaTicket ticket,
                IssuerTrustSpec issuer,
                boolean forceOfflineDelegated
        ) {
            this(allowed, outcome, denyReasonKey, ticket, issuer, forceOfflineDelegated, false);
        }
    }

    private record OpenWindowRule(
            EnumSet<DayOfWeek> days,
            boolean useUtc,
            LocalTime start,
            LocalTime endInclusive,
            boolean overnight
    ) {
    }

    private final KeyDirectorySpi keyDirectory;
    private final NonceStoreSpi nonceStore;
    private final VisaAuditSinkSpi auditSink;
    private final int clockSkewSeconds;

    public FederationPolicyEngine(
            KeyDirectorySpi keyDirectory,
            NonceStoreSpi nonceStore,
            VisaAuditSinkSpi auditSink,
            int clockSkewSeconds
    ) {
        this.keyDirectory = Objects.requireNonNull(keyDirectory, "keyDirectory");
        this.nonceStore = Objects.requireNonNull(nonceStore, "nonceStore");
        this.auditSink = auditSink == null ? VisaAuditSinkSpi.noop() : auditSink;
        this.clockSkewSeconds = Math.max(0, Math.min(clockSkewSeconds, TicketWireCodec.MAX_CLOCK_SKEW_SECONDS));
    }

    public VerificationDecision verifyArrival(VerificationRequest req) {
        Objects.requireNonNull(req, "req");
        String remoteIp = req.remoteAddress() == null ? "unknown" : req.remoteAddress().getHostAddress();
        String connUsername = req.connectionUsername() == null ? "" : req.connectionUsername();

        // 1. Decode wire frame strictly
        TicketWireCodec.DecodedFrame frame;
        try {
            frame = TicketWireCodec.decodeFrame(req.wireBytes());
        } catch (IllegalArgumentException ex) {
            return deny(
                    EventOutcome.DENIED_INVALID_FRAME,
                    "deny.invalid_frame",
                    "unknown",
                    connUsername,
                    remoteIp,
                    ex.getMessage(),
                    null,
                    null
            );
        }

        VisaTicket ticket = frame.ticket();

        // 2. Resolve issuer by kid, verify revocation status and sourceId binding
        Optional<IssuerTrustSpec> optIssuer = keyDirectory.findByKid(ticket.kid());
        if (optIssuer.isEmpty()) {
            return deny(
                    EventOutcome.DENIED_UNKNOWN_ISSUER,
                    "deny.unknown_issuer",
                    ticket.sourceId(),
                    connUsername,
                    remoteIp,
                    "unknown_kid=" + Ed25519KeySupport.toHex(ticket.kid()),
                    ticket,
                    null
            );
        }
        IssuerTrustSpec issuer = optIssuer.get();
        if (keyDirectory.isRevoked(issuer.issuerId(), ticket.kid())
                || !issuer.issuerId().equals(ticket.sourceId())) {
            return deny(
                    EventOutcome.DENIED_UNKNOWN_ISSUER,
                    "deny.unknown_issuer",
                    ticket.sourceId(),
                    connUsername,
                    remoteIp,
                    "revoked_or_source_mismatch",
                    ticket,
                    issuer
            );
        }

        // 3. Verify Ed25519 signature over DST || signedBody before checking policy/bindings
        if (!TicketWireCodec.verifySignature(frame, issuer.publicKey())) {
            return deny(
                    EventOutcome.DENIED_INVALID_SIGNATURE,
                    "deny.invalid_signature",
                    issuer.issuerId(),
                    connUsername,
                    remoteIp,
                    "ed25519_verify_failed",
                    ticket,
                    issuer
            );
        }

        // 4. Verify validity timestamps with bounded clock skew
        long nowSec = req.nowEpochSec();
        boolean expired = nowSec > saturatingAdd(ticket.expiresAtSec(), clockSkewSeconds);
        boolean notYetValid = ticket.issuedAtSec() > saturatingAdd(nowSec, clockSkewSeconds);
        if (expired || notYetValid) {
            return deny(
                    EventOutcome.DENIED_EXPIRED,
                    "deny.expired",
                    issuer.issuerId(),
                    connUsername,
                    remoteIp,
                    "iat=" + ticket.issuedAtSec() + ",exp=" + ticket.expiresAtSec() + ",now=" + nowSec,
                    ticket,
                    issuer
            );
        }

        // 5. Verify target audience
        if (req.localServerId() == null || !ticket.targetAud().equals(req.localServerId())) {
            return deny(
                    EventOutcome.DENIED_AUDIENCE_MISMATCH,
                    "deny.audience_mismatch",
                    issuer.issuerId(),
                    connUsername,
                    remoteIp,
                    "expected=" + req.localServerId() + ",actual=" + ticket.targetAud(),
                    ticket,
                    issuer
            );
        }

        // 6. Verify normalized virtual host and fail-closed port binding
        String normalizedHost = IdentityIsolator.normalizeVirtualHost(req.rawVirtualHost());
        if (!normalizedHost.equals(ticket.targetHost())) {
            return deny(
                    EventOutcome.DENIED_VIRTUAL_HOST_MISMATCH,
                    "deny.virtual_host_mismatch",
                    issuer.issuerId(),
                    connUsername,
                    remoteIp,
                    "host_mismatch",
                    ticket,
                    issuer
            );
        }
        if (req.checkVirtualHostPort()) {
            int effectivePort = req.connectionPort() > 0 ? req.connectionPort() : req.localServerPort();
            if (effectivePort <= 0 || effectivePort != ticket.targetPort()) {
                return deny(
                        EventOutcome.DENIED_VIRTUAL_HOST_MISMATCH,
                        "deny.virtual_host_mismatch",
                        issuer.issuerId(),
                        connUsername,
                        remoteIp,
                        "port_mismatch",
                        ticket,
                        issuer
                );
            }
        }

        // 7. Verify exact case-sensitive username match
        if (!ticket.username().equals(req.connectionUsername())) {
            return deny(
                    EventOutcome.DENIED_USERNAME_MISMATCH,
                    "deny.username_mismatch",
                    issuer.issuerId(),
                    connUsername,
                    remoteIp,
                    "username_mismatch",
                    ticket,
                    issuer
            );
        }

        // 8. Verify IP / subnet binding if configured
        if (issuer.ipBindingMode() != IpBindingMode.NONE) {
            if (!ticket.isSubnetBound() || req.remoteAddress() == null) {
                return deny(
                        EventOutcome.DENIED_SUBNET_MISMATCH,
                        "deny.subnet_mismatch",
                        issuer.issuerId(),
                        connUsername,
                        remoteIp,
                        "missing_subnet_binding",
                        ticket,
                        issuer
                );
            }
            byte[] computedHash = IdentityIsolator.computeSubnetHash(req.remoteAddress(), issuer.ipBindingMode());
            if (!MessageDigest.isEqual(ticket.subnetHash(), computedHash)) {
                return deny(
                        EventOutcome.DENIED_SUBNET_MISMATCH,
                        "deny.subnet_mismatch",
                        issuer.issuerId(),
                        connUsername,
                        remoteIp,
                        "subnet_hash_mismatch",
                        ticket,
                        issuer
                );
            }
        }

        // 9. Evaluate arrival policy gates (groups, atomic concurrency quota, open time window)
        if (!matchesAllowedGroups(issuer.allowedSourceGroups(), ticket.groupTags())) {
            return deny(
                    EventOutcome.DENIED_POLICY_GATE,
                    "deny.policy_gate",
                    issuer.issuerId(),
                    connUsername,
                    remoteIp,
                    "group_not_allowed",
                    ticket,
                    issuer
            );
        }

        boolean quotaAcquired = false;
        if (issuer.maxConcurrentVisitors() > 0) {
            if (req.visitorQuotaSpi() != null) {
                if (!req.visitorQuotaSpi().tryAcquireSlot(issuer.issuerId(), issuer.maxConcurrentVisitors())) {
                    return deny(
                            EventOutcome.DENIED_POLICY_GATE,
                            "deny.policy_gate",
                            issuer.issuerId(),
                            connUsername,
                            remoteIp,
                            "max_concurrent_visitors_reached",
                            ticket,
                            issuer
                    );
                }
                quotaAcquired = true;
            } else if (req.currentVisitorsForIssuer() >= issuer.maxConcurrentVisitors()) {
                return deny(
                        EventOutcome.DENIED_POLICY_GATE,
                        "deny.policy_gate",
                        issuer.issuerId(),
                        connUsername,
                        remoteIp,
                        "max_concurrent_visitors_reached",
                        ticket,
                        issuer
                );
            }
        }

        boolean committed = false;
        try {
            ZoneId zone = req.clockZone() == null ? ZoneId.systemDefault() : req.clockZone();
            ZonedDateTime nowZdt = ZonedDateTime.ofInstant(Instant.ofEpochSecond(nowSec), zone);
            if (!isWithinOpenWindow(issuer.openWindowSpec(), nowZdt)) {
                return deny(
                        EventOutcome.DENIED_POLICY_GATE,
                        "deny.policy_gate",
                        issuer.issuerId(),
                        connUsername,
                        remoteIp,
                        "outside_open_window",
                        ticket,
                        issuer
                );
            }

            // 10. Compliance double-lock for delegated upstream session mode
            if (issuer.sessionPolicy() == SessionPolicy.FEDERATED_DELEGATED
                    && !issuer.operatorEulaComplianceConfirmed()) {
                return deny(
                        EventOutcome.DENIED_COMPLIANCE_UNCONFIRMED,
                        "deny.compliance_unconfirmed",
                        issuer.issuerId(),
                        connUsername,
                        remoteIp,
                        "delegated_session_missing_operator_confirmation",
                        ticket,
                        issuer
                );
            }

            // 11. Atomic one-time nonce consumption LAST (retain strictly past inclusive expiry + skew second)
            long retainUntilSec = saturatingAdd(ticket.expiresAtSec(), (long) clockSkewSeconds + 1L);
            long expiresAtMs = safeSecondsToMillis(retainUntilSec);
            long nowMs = safeSecondsToMillis(nowSec);
            String nonceHex = Ed25519KeySupport.toHex(ticket.nonce());
            NonceStoreSpi.ConsumeResult consumeResult =
                    nonceStore.consumeOnce(issuer.issuerId(), nonceHex, expiresAtMs, nowMs);

            if (consumeResult == NonceStoreSpi.ConsumeResult.REPLAY) {
                return deny(
                        EventOutcome.DENIED_REPLAY,
                        "deny.replay",
                        issuer.issuerId(),
                        connUsername,
                        remoteIp,
                        "nonce=" + nonceHex,
                        ticket,
                        issuer
                );
            }
            if (consumeResult == NonceStoreSpi.ConsumeResult.CAPACITY_EXHAUSTED_FAIL_CLOSED) {
                return deny(
                        EventOutcome.DENIED_CAPACITY_FAIL_CLOSED,
                        "deny.capacity_fail_closed",
                        issuer.issuerId(),
                        connUsername,
                        remoteIp,
                        "nonce_store_capacity_exhausted",
                        ticket,
                        issuer
                );
            }

            boolean forceOfflineDelegated = issuer.isDelegatedSessionActive();
            EventOutcome outcome = forceOfflineDelegated
                    ? EventOutcome.VERIFIED_FEDERATED_DELEGATED
                    : EventOutcome.VERIFIED_MOJANG_STRICT;
            auditSink.record(
                    outcome,
                    issuer.issuerId(),
                    ticket.username(),
                    remoteIp,
                    "tier=" + issuer.trustTier().name()
            );
            committed = true;
            return new VerificationDecision(true, outcome, "", ticket, issuer, forceOfflineDelegated, quotaAcquired);
        } finally {
            if (quotaAcquired && !committed && req.visitorQuotaSpi() != null) {
                req.visitorQuotaSpi().releaseSlot(issuer.issuerId());
            }
        }
    }

    public static boolean isValidOpenWindowSpec(String windowSpec) {
        if (windowSpec == null || windowSpec.isBlank()) {
            return true;
        }
        return parseOpenWindowRule(windowSpec) != null;
    }

    public static boolean isWithinOpenWindow(String windowSpec, ZonedDateTime now) {
        if (windowSpec == null || windowSpec.isBlank()) {
            return true;
        }
        if (now == null) {
            return false;
        }
        OpenWindowRule rule = parseOpenWindowRule(windowSpec);
        if (rule == null) {
            return false;
        }
        ZonedDateTime effectiveNow = rule.useUtc() ? now.withZoneSameInstant(ZoneOffset.UTC) : now;
        LocalTime current = effectiveNow.toLocalTime();
        DayOfWeek today = effectiveNow.getDayOfWeek();
        if (!rule.overnight()) {
            return rule.days().contains(today)
                    && !current.isBefore(rule.start())
                    && !current.isAfter(rule.endInclusive());
        }
        DayOfWeek yesterday = today.minus(1);
        return (rule.days().contains(today) && !current.isBefore(rule.start()))
                || (rule.days().contains(yesterday) && !current.isAfter(rule.endInclusive()));
    }

    public static boolean matchesAllowedGroups(List<String> allowedGroups, List<String> ticketGroupTags) {
        if (allowedGroups == null || allowedGroups.isEmpty()) {
            return true;
        }
        Set<String> normalizedAllowed = new HashSet<>();
        for (String group : allowedGroups) {
            if (group != null && !group.isBlank()) {
                normalizedAllowed.add(group.trim().toLowerCase(Locale.ROOT));
            }
        }
        if (normalizedAllowed.isEmpty()) {
            return true;
        }
        if (ticketGroupTags == null || ticketGroupTags.isEmpty()) {
            return false;
        }
        for (String tag : ticketGroupTags) {
            if (tag != null && normalizedAllowed.contains(tag.trim().toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private VerificationDecision deny(
            EventOutcome outcome,
            String denyReasonKey,
            String issuerId,
            String username,
            String remoteIp,
            String detail,
            VisaTicket ticket,
            IssuerTrustSpec issuer
    ) {
        auditSink.record(outcome, issuerId, username, remoteIp, detail == null ? "" : detail);
        return new VerificationDecision(false, outcome, denyReasonKey, ticket, issuer, false, false);
    }

    private static OpenWindowRule parseOpenWindowRule(String windowSpec) {
        String spec = windowSpec.trim();
        boolean useUtc = false;
        if (spec.toUpperCase(Locale.ROOT).endsWith("UTC")) {
            useUtc = true;
            spec = spec.substring(0, spec.length() - 3).trim();
        }
        if (spec.isEmpty()) {
            return null;
        }

        EnumSet<DayOfWeek> days = ALL_DAYS;
        String timeRangePart = spec;
        String[] parts = spec.split("\\s+");
        if (parts.length == 2) {
            days = parseDaySet(parts[0]);
            if (days == null || days.isEmpty()) {
                return null;
            }
            timeRangePart = parts[1];
        } else if (parts.length != 1) {
            return null;
        }

        int dashIdx = timeRangePart.indexOf('-');
        if (dashIdx <= 0 || dashIdx != timeRangePart.lastIndexOf('-') || dashIdx == timeRangePart.length() - 1) {
            return null;
        }
        String startStr = timeRangePart.substring(0, dashIdx).trim();
        String endStr = timeRangePart.substring(dashIdx + 1).trim();
        LocalTime start = parseHourMinute(startStr);
        if (start == null) {
            return null;
        }

        if ("24:00".equals(endStr)) {
            return new OpenWindowRule(days, useUtc, start, LocalTime.MAX, false);
        }

        LocalTime endRaw = parseHourMinute(endStr);
        if (endRaw == null || start.equals(endRaw)) {
            return null;
        }
        LocalTime endInclusive = endRaw.withSecond(59).withNano(999_999_999);
        boolean overnight = start.isAfter(endRaw);
        return new OpenWindowRule(days, useUtc, start, endInclusive, overnight);
    }

    private static EnumSet<DayOfWeek> parseDaySet(String daySpec) {
        if (daySpec == null || daySpec.isBlank()) {
            return null;
        }
        EnumSet<DayOfWeek> result = EnumSet.noneOf(DayOfWeek.class);
        String[] tokens = daySpec.split(",");
        for (String rawToken : tokens) {
            String token = rawToken.trim();
            if (token.isEmpty()) {
                return null;
            }
            int dashIdx = token.indexOf('-');
            if (dashIdx < 0) {
                DayOfWeek day = parseDayOfWeek(token);
                if (day == null) {
                    return null;
                }
                result.add(day);
            } else {
                if (dashIdx == 0 || dashIdx != token.lastIndexOf('-') || dashIdx == token.length() - 1) {
                    return null;
                }
                DayOfWeek from = parseDayOfWeek(token.substring(0, dashIdx).trim());
                DayOfWeek to = parseDayOfWeek(token.substring(dashIdx + 1).trim());
                if (from == null || to == null) {
                    return null;
                }
                DayOfWeek cursor = from;
                while (true) {
                    result.add(cursor);
                    if (cursor == to) {
                        break;
                    }
                    cursor = cursor.plus(1);
                }
            }
        }
        return result;
    }

    private static DayOfWeek parseDayOfWeek(String token) {
        return switch (token.toLowerCase(Locale.ROOT)) {
            case "mon", "monday" -> DayOfWeek.MONDAY;
            case "tue", "tuesday" -> DayOfWeek.TUESDAY;
            case "wed", "wednesday" -> DayOfWeek.WEDNESDAY;
            case "thu", "thursday" -> DayOfWeek.THURSDAY;
            case "fri", "friday" -> DayOfWeek.FRIDAY;
            case "sat", "saturday" -> DayOfWeek.SATURDAY;
            case "sun", "sunday" -> DayOfWeek.SUNDAY;
            default -> null;
        };
    }

    private static LocalTime parseHourMinute(String part) {
        if (part.length() != 5 || part.charAt(2) != ':') {
            return null;
        }
        try {
            int hour = Integer.parseInt(part.substring(0, 2));
            int minute = Integer.parseInt(part.substring(3, 5));
            if (hour < 0 || hour > 23 || minute < 0 || minute > 59) {
                return null;
            }
            return LocalTime.of(hour, minute);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private static long saturatingAdd(long a, long b) {
        if (b > 0 && a > Long.MAX_VALUE - b) {
            return Long.MAX_VALUE;
        }
        if (b < 0 && a < Long.MIN_VALUE - b) {
            return Long.MIN_VALUE;
        }
        return a + b;
    }

    private static long safeSecondsToMillis(long epochSec) {
        try {
            return Math.multiplyExact(epochSec, 1000L);
        } catch (ArithmeticException ex) {
            return epochSec >= 0 ? Long.MAX_VALUE : Long.MIN_VALUE;
        }
    }
}
