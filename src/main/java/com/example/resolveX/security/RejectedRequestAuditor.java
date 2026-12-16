package com.example.resolveX.security;

import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

import com.example.resolveX.config.RejectedRequestAuditProperties;
import com.example.resolveX.entity.AuditAction;
import com.example.resolveX.service.AuditService;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Leaves a trace of refused requests: 403s for authenticated callers, and bearer tokens that were
 * presented but rejected. Requests that carry no credentials at all are not recorded, as they are
 * routine noise rather than a sign of probing.
 *
 * <p>Writes are capped per source and globally; once a cap is reached, further rejections in that
 * window are refused as usual but not recorded, and the suppression is logged once. The token itself
 * is never recorded. Failing to record never changes the response the caller receives.</p>
 */
@Component
public class RejectedRequestAuditor {

    /** Why a presented bearer token was rejected. Visible only to ADMINs through the audit log. */
    public enum TokenRejection {
        /** "Bearer" scheme with no token. */
        MISSING_TOKEN,
        /** Not a well-formed signed JWT. */
        MALFORMED,
        /** Signature does not verify: forged, or signed with another key. */
        BAD_SIGNATURE,
        EXPIRED,
        /** Signed with our key but issued for another environment. */
        WRONG_ISSUER,
        /** Signed and current, but required claims are missing or invalid. */
        INVALID_CLAIMS,
        /** Valid token issued before the account's password was changed or reset. */
        SESSION_ENDED,
        /** Valid token for an account that is disabled or no longer exists. */
        ACCOUNT_UNAVAILABLE
    }

    private static final Logger log = LoggerFactory.getLogger(RejectedRequestAuditor.class);
    private static final int MAX_PATH_LENGTH = 200;
    private static final String GLOBAL_KEY = "*";

    private final AttemptLimiter perSource;
    private final AttemptLimiter global;
    private final AuditService auditService;

    public RejectedRequestAuditor(RejectedRequestAuditProperties properties, AuditService auditService) {
        Clock clock = Clock.systemUTC();
        this.perSource = new AttemptLimiter(properties.perSourceMax(), properties.perSourceWindow(),
                properties.maxTrackedKeys(), clock);
        this.global = new AttemptLimiter(properties.globalMax(), properties.globalWindow(), 1, clock);
        this.auditService = auditService;
    }

    /** Records a 403 for the authenticated caller in the current security context. */
    public void accessDenied(HttpServletRequest request) {
        JwtPrincipal actor = currentPrincipal();
        String source = actor != null ? "user:" + actor.userId() : "address:" + request.getRemoteAddr();
        Map<String, Object> details = requestDetails(request);
        if (!withinCaps(source)) {
            return;
        }
        log.warn("Access denied: userId={} method={} path={} client={}",
                actor == null ? null : actor.userId(), details.get("method"), details.get("path"),
                sanitize(request.getRemoteAddr()));
        write(AuditAction.ACCESS_DENIED, details);
    }

    /**
     * Records a rejected bearer token.
     *
     * @param subjectUserId the token's subject, only when its signature was verified (expired tokens,
     *                      unavailable accounts); {@code null} for tokens that cannot be trusted
     */
    public void tokenRejected(HttpServletRequest request, TokenRejection reason, Long subjectUserId) {
        if (!withinCaps("address:" + request.getRemoteAddr())) {
            return;
        }
        Map<String, Object> details = requestDetails(request);
        details.put("reason", reason.name());
        if (subjectUserId != null) {
            details.put("subjectUserId", subjectUserId);
        }
        log.warn("Bearer token rejected: reason={} subjectUserId={} method={} path={} client={}",
                reason, subjectUserId, details.get("method"), details.get("path"),
                sanitize(request.getRemoteAddr()));
        write(AuditAction.TOKEN_REJECTED, details);
    }

    private boolean withinCaps(String source) {
        AttemptLimiter.Decision sourceDecision = perSource.attempt(source);
        if (sourceDecision.blocked()) {
            if (sourceDecision.firstRejection()) {
                log.warn("Too many rejected requests from {}; not recording more for {}s",
                        sanitize(source), sourceDecision.retryAfter().toSeconds());
            }
            return false;
        }
        AttemptLimiter.Decision globalDecision = global.attempt(GLOBAL_KEY);
        if (globalDecision.blocked()) {
            if (globalDecision.firstRejection()) {
                log.warn("Too many rejected requests overall; not recording more for {}s",
                        globalDecision.retryAfter().toSeconds());
            }
            return false;
        }
        return true;
    }

    private void write(AuditAction action, Map<String, Object> details) {
        try {
            auditService.recordRejectedRequest(action, details);
        } catch (RuntimeException exception) {
            // The caller is refused either way; an unavailable audit store must not turn a 401/403 into a 500.
            log.error("Could not record {} in the audit log", action, exception);
        }
    }

    private static Map<String, Object> requestDetails(HttpServletRequest request) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("method", sanitize(request.getMethod()));
        details.put("path", sanitize(request.getRequestURI()));
        return details;
    }

    /** Truncates and strips control characters so request data cannot forge log lines. */
    static String sanitize(String value) {
        if (value == null) {
            return null;
        }
        String truncated = value.length() <= MAX_PATH_LENGTH ? value : value.substring(0, MAX_PATH_LENGTH);
        return truncated.replaceAll("\\p{Cntrl}", "?");
    }

    private static JwtPrincipal currentPrincipal() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return authentication != null && authentication.getPrincipal() instanceof JwtPrincipal principal
                ? principal
                : null;
    }
}
