package com.example.resolveX.security;

import java.time.Clock;

import org.springframework.stereotype.Component;

import com.example.resolveX.config.LoginRateLimitProperties;
import com.example.resolveX.exception.LoginThrottledException;
import com.example.resolveX.service.AuditService;

/**
 * Throttles sign-in by client address (every attempt counts) and by account (failed attempts count,
 * from any address). Checked before the account lookup and password hash, so throttled requests
 * cost neither database work nor hashing CPU.
 *
 * <p>The account limit applies to any submitted email, existing or not, so throttling reveals
 * nothing about which accounts exist. A successful sign-in clears the account's failures.</p>
 */
@Component
public class LoginRateLimiter {

    /** Which limit rejected the attempt; recorded in the audit log. */
    public enum Scope {
        CLIENT_ADDRESS,
        ACCOUNT
    }

    private final AttemptLimiter byClientAddress;
    private final AttemptLimiter byAccount;
    private final AuditService auditService;

    public LoginRateLimiter(LoginRateLimitProperties properties, AuditService auditService) {
        Clock clock = Clock.systemUTC();
        this.byClientAddress = new AttemptLimiter(properties.ipMaxAttempts(), properties.ipWindow(),
                properties.maxTrackedKeys(), clock);
        this.byAccount = new AttemptLimiter(properties.accountMaxFailures(), properties.accountWindow(),
                properties.maxTrackedKeys(), clock);
        this.auditService = auditService;
    }

    /**
     * Counts this attempt against the client address and rejects it if either limit is exceeded.
     * Only the first rejection per key and window is audited, so a flood of throttled requests
     * cannot flood the audit log.
     *
     * @throws LoginThrottledException with the time until the caller may retry
     */
    public void checkAllowed(String clientAddress, String email) {
        if (clientAddress != null) {
            reject(byClientAddress.attempt(clientAddress), Scope.CLIENT_ADDRESS, email);
        }
        reject(byAccount.check(email), Scope.ACCOUNT, email);
    }

    public void recordFailure(String email) {
        byAccount.record(email);
    }

    public void recordSuccess(String email) {
        byAccount.reset(email);
    }

    private void reject(AttemptLimiter.Decision decision, Scope scope, String email) {
        if (!decision.blocked()) {
            return;
        }
        if (decision.firstRejection()) {
            auditService.recordLoginThrottled(email, scope);
        }
        throw new LoginThrottledException(decision.retryAfter());
    }
}
