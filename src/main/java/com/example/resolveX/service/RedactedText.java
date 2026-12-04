package com.example.resolveX.service;

import java.util.Map;
import java.util.Objects;

import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Free text (incident title or description) as it appears in an audit snapshot.
 *
 * <p>People sometimes paste secrets or personal data into free text, and audit rows can never be
 * edited, so the text itself must never reach the audit log; otherwise purging an incident could not
 * remove it. This holder keeps the real text only in memory so that changes can still be detected
 * ({@link #equals}), while every serialized or printed form exposes just its length.</p>
 */
public final class RedactedText {

    private final String text;

    private RedactedText(String text) {
        this.text = text;
    }

    /** Returns {@code null} for {@code null}, so a missing value stays distinguishable from empty text. */
    public static RedactedText of(String text) {
        return text == null ? null : new RedactedText(text);
    }

    /** The only form written to the audit log. */
    @JsonValue
    public Map<String, Object> auditForm() {
        return Map.of("redacted", true, "length", text.codePointCount(0, text.length()));
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof RedactedText that && text.equals(that.text);
    }

    @Override
    public int hashCode() {
        return Objects.hash(text);
    }

    @Override
    public String toString() {
        return "RedactedText" + auditForm();
    }
}
