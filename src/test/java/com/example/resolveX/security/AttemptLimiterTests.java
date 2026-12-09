package com.example.resolveX.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import org.junit.jupiter.api.Test;

class AttemptLimiterTests {

    /** A clock the test can move forward. */
    private static final class TestClock extends Clock {
        private Instant now = Instant.parse("2026-12-09T10:00:00Z");

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    }

    private final TestClock clock = new TestClock();

    @Test
    void blocksOnceTheLimitIsReachedAndReportsTimeUntilTheWindowEnds() {
        AttemptLimiter limiter = new AttemptLimiter(3, Duration.ofMinutes(1), 100, clock);

        for (int i = 0; i < 3; i++) {
            assertFalse(limiter.attempt("ip").blocked());
        }
        clock.advance(Duration.ofSeconds(20));
        AttemptLimiter.Decision decision = limiter.attempt("ip");

        assertTrue(decision.blocked());
        assertEquals(Duration.ofSeconds(40), decision.retryAfter());
    }

    @Test
    void windowExpiryLiftsTheBlock() {
        AttemptLimiter limiter = new AttemptLimiter(1, Duration.ofMinutes(1), 100, clock);
        limiter.attempt("ip");
        assertTrue(limiter.attempt("ip").blocked());

        clock.advance(Duration.ofMinutes(1));

        assertFalse(limiter.attempt("ip").blocked());
    }

    @Test
    void onlyTheFirstRejectionInAWindowIsFlagged() {
        AttemptLimiter limiter = new AttemptLimiter(1, Duration.ofMinutes(1), 100, clock);
        limiter.attempt("ip");

        assertTrue(limiter.attempt("ip").firstRejection());
        assertFalse(limiter.attempt("ip").firstRejection());

        clock.advance(Duration.ofMinutes(1));
        limiter.attempt("ip");
        assertTrue(limiter.attempt("ip").firstRejection(), "a new window reports its first rejection again");
    }

    @Test
    void checkDoesNotCountButRecordDoes() {
        AttemptLimiter limiter = new AttemptLimiter(2, Duration.ofMinutes(15), 100, clock);

        assertFalse(limiter.check("user@example.com").blocked());
        assertFalse(limiter.check("user@example.com").blocked());
        limiter.record("user@example.com");
        limiter.record("user@example.com");

        assertTrue(limiter.check("user@example.com").blocked());
    }

    @Test
    void resetClearsTheKey() {
        AttemptLimiter limiter = new AttemptLimiter(1, Duration.ofMinutes(15), 100, clock);
        limiter.record("user@example.com");
        assertTrue(limiter.check("user@example.com").blocked());

        limiter.reset("user@example.com");

        assertFalse(limiter.check("user@example.com").blocked());
    }

    @Test
    void keysAreIndependent() {
        AttemptLimiter limiter = new AttemptLimiter(1, Duration.ofMinutes(1), 100, clock);
        limiter.attempt("a");

        assertTrue(limiter.attempt("a").blocked());
        assertFalse(limiter.attempt("b").blocked());
    }

    @Test
    void trackedKeysAreBoundedAndExpiredKeysAreEvicted() {
        AttemptLimiter limiter = new AttemptLimiter(5, Duration.ofMinutes(1), 3, clock);
        limiter.attempt("a");
        limiter.attempt("b");
        limiter.attempt("c");

        limiter.attempt("d"); // table full of live keys: not tracked, and not blocked
        assertEquals(3, limiter.trackedKeys());

        clock.advance(Duration.ofMinutes(1));
        limiter.attempt("e"); // expired keys are evicted to make room
        assertEquals(1, limiter.trackedKeys());
    }
}
