package com.example.resolveX.exception;

import java.time.Duration;

/** Sign-in is temporarily refused because a rate limit was reached. */
public class LoginThrottledException extends RuntimeException {

    private final Duration retryAfter;

    public LoginThrottledException(Duration retryAfter) {
        super("Too many sign-in attempts. Try again later.");
        this.retryAfter = retryAfter;
    }

    /** Whole seconds until the caller may retry, rounded up and at least one. */
    public long retryAfterSeconds() {
        return Math.max(1, (retryAfter.toMillis() + 999) / 1000);
    }
}
