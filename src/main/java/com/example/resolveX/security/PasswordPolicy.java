package com.example.resolveX.security;

import java.nio.charset.StandardCharsets;

/**
 * Password rules shared by account provisioning and login.
 *
 * <p>BCrypt only uses the first 72 bytes of its input. Spring Security rejects longer
 * passwords when encoding but silently truncates them when matching, so longer
 * passwords are refused explicitly rather than partially compared.</p>
 */
public final class PasswordPolicy {

    public static final int MIN_LENGTH = 15;
    public static final int MAX_BYTES = 72;

    private PasswordPolicy() {
    }

    public static boolean exceedsMaxBytes(String password) {
        return password != null && password.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES;
    }
}
