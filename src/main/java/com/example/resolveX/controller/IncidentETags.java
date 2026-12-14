package com.example.resolveX.controller;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.example.resolveX.exception.InvalidRequestException;

/**
 * An incident's ETag is its version number in quotes, for example {@code "3"}. Clients send it back
 * in If-Match so a write based on an out-of-date copy is refused (412) instead of overwriting a
 * change they have not seen.
 */
final class IncidentETags {

    /** One strong ETag holding a version; the quotes are optional so it is easy to type in Swagger UI. */
    private static final Pattern VERSION = Pattern.compile("\"(\\d{1,18})\"|(\\d{1,18})");

    private IncidentETags() {
    }

    static String of(long version) {
        return "\"" + version + "\"";
    }

    /**
     * The version named by an If-Match header, or {@code null} when the header is absent.
     *
     * <p>Only a single version is accepted. {@code *} ("any version") and weak tags ({@code W/"3"})
     * are rejected rather than treated as a match, because either would let a client skip the check.</p>
     */
    static Long expectedVersion(String ifMatch) {
        if (ifMatch == null || ifMatch.isBlank()) {
            return null;
        }
        Matcher matcher = VERSION.matcher(ifMatch.trim());
        if (!matcher.matches()) {
            throw new InvalidRequestException(
                    "If-Match must be the incident's ETag from your last read, for example \"3\"");
        }
        return Long.parseLong(matcher.group(1) != null ? matcher.group(1) : matcher.group(2));
    }
}
