package com.example.resolveX.config;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Throttling for {@code POST /auth/login}.
 *
 * @param ipMaxAttempts      login attempts (successful or not) allowed per client address per window;
 *                           bounds password-hash CPU cost and guessing from one source
 * @param ipWindow           window for {@code ipMaxAttempts}
 * @param accountMaxFailures failed attempts allowed per email address per window, counted across all
 *                           client addresses; stops guessing distributed over many addresses
 * @param accountWindow      window for {@code accountMaxFailures}; also how long the account stays
 *                           throttled once the limit is reached
 * @param maxTrackedKeys     upper bound on tracked addresses/emails per limiter, so the limiter
 *                           itself cannot be used to exhaust memory
 */
@ConfigurationProperties("app.login-rate-limit")
public record LoginRateLimitProperties(
        @DefaultValue("30") int ipMaxAttempts,
        @DefaultValue("1m") Duration ipWindow,
        @DefaultValue("5") int accountMaxFailures,
        @DefaultValue("15m") Duration accountWindow,
        @DefaultValue("100000") int maxTrackedKeys
) {
    public LoginRateLimitProperties {
        if (ipMaxAttempts < 1 || accountMaxFailures < 1 || maxTrackedKeys < 1) {
            throw new IllegalArgumentException("Login rate limits must be at least 1");
        }
        if (ipWindow.isNegative() || ipWindow.isZero() || accountWindow.isNegative() || accountWindow.isZero()) {
            throw new IllegalArgumentException("Login rate-limit windows must be positive");
        }
    }
}
