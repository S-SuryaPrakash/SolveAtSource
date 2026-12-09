package com.example.resolveX.security;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Counts attempts per key in fixed time windows, in memory.
 *
 * <p>Thread-safe. State is per application instance; running several instances behind a load
 * balancer requires a shared store (for example, Redis) to enforce one global limit.</p>
 */
public final class AttemptLimiter {

    /** Outcome of a check: whether the key is over its limit, for how long, and whether this is the first rejection in the window. */
    public record Decision(boolean blocked, Duration retryAfter, boolean firstRejection) {

        static final Decision ALLOWED = new Decision(false, Duration.ZERO, false);
    }

    private static final class Window {
        final Instant start;
        int count;
        boolean rejectionReported;

        Window(Instant start) {
            this.start = start;
        }
    }

    private final int maxAttempts;
    private final Duration window;
    private final int maxKeys;
    private final Clock clock;
    private final ConcurrentHashMap<String, Window> windows = new ConcurrentHashMap<>();

    public AttemptLimiter(int maxAttempts, Duration window, int maxKeys, Clock clock) {
        this.maxAttempts = maxAttempts;
        this.window = window;
        this.maxKeys = maxKeys;
        this.clock = clock;
    }

    /** Counts an attempt for the key and reports whether it exceeds the limit. */
    public Decision attempt(String key) {
        return evaluate(key, true);
    }

    /** Reports whether the key is already at its limit, without counting an attempt. */
    public Decision check(String key) {
        return evaluate(key, false);
    }

    /** Counts an attempt (for example, a failed login) without checking the limit. */
    public void record(String key) {
        Instant now = clock.instant();
        if (!windows.containsKey(key) && !hasRoomForNewKey(now)) {
            return;
        }
        windows.compute(key, (ignored, current) -> {
            Window active = current == null || isExpired(current, now) ? new Window(now) : current;
            active.count++;
            return active;
        });
    }

    /** Clears the key, for example after a successful login. */
    public void reset(String key) {
        windows.remove(key);
    }

    private Decision evaluate(String key, boolean countAttempt) {
        Instant now = clock.instant();
        if (!windows.containsKey(key) && (!countAttempt || !hasRoomForNewKey(now))) {
            // Nothing recorded yet, or the table is full of live keys: allow rather than block
            // everyone. Other limits still apply.
            return Decision.ALLOWED;
        }
        Decision[] result = {Decision.ALLOWED};
        windows.compute(key, (ignored, current) -> {
            Window active = current == null || isExpired(current, now) ? new Window(now) : current;
            if (active.count >= maxAttempts) {
                Duration retryAfter = Duration.between(now, active.start.plus(window));
                result[0] = new Decision(true, retryAfter, !active.rejectionReported);
                active.rejectionReported = true;
            } else if (countAttempt) {
                active.count++;
            }
            return active.count == 0 ? null : active;
        });
        return result[0];
    }

    private boolean isExpired(Window candidate, Instant now) {
        return !now.isBefore(candidate.start.plus(window));
    }

    /** Evicts expired windows when the table is full; returns whether a new key may be added. */
    private boolean hasRoomForNewKey(Instant now) {
        if (windows.size() < maxKeys) {
            return true;
        }
        windows.values().removeIf(candidate -> isExpired(candidate, now));
        return windows.size() < maxKeys;
    }

    int trackedKeys() {
        return windows.size();
    }
}
