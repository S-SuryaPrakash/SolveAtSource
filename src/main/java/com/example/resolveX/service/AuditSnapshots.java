package com.example.resolveX.service;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

import com.example.resolveX.entity.Incident;
import com.example.resolveX.entity.User;

/**
 * Audit-safe views of records. Only fields listed here reach the audit log, so secrets such as
 * password hashes can never be recorded by accident. Free text that users type (incident title and
 * description) is wrapped in {@link RedactedText}, so the log records that it changed and its
 * length, but never its content.
 */
public final class AuditSnapshots {

    private AuditSnapshots() {
    }

    public static Map<String, Object> of(Incident incident) {
        Map<String, Object> snapshot = new LinkedHashMap<>();
        snapshot.put("title", RedactedText.of(incident.getTitle()));
        snapshot.put("description", RedactedText.of(incident.getDescription()));
        snapshot.put("status", incident.getStatus() == null ? null : incident.getStatus().getDisplayValue());
        snapshot.put("priority", incident.getPriority() == null ? null : incident.getPriority().getDisplayValue());
        snapshot.put("category", incident.getCategory());
        snapshot.put("createdByUserId", incident.getCreatedBy() == null ? null : incident.getCreatedBy().getId());
        snapshot.put("assignedToUserId", incident.getAssignedTo() == null ? null : incident.getAssignedTo().getId());
        return snapshot;
    }

    public static Map<String, Object> of(User user) {
        Map<String, Object> snapshot = new LinkedHashMap<>();
        snapshot.put("name", user.getName());
        snapshot.put("email", user.getEmail());
        snapshot.put("role", user.getRole() == null ? null : user.getRole().name());
        snapshot.put("enabled", user.isEnabled());
        return snapshot;
    }

    /** Returns {@code {"field": {"from": old, "to": new}}} for every field whose value changed. */
    public static Map<String, Object> diff(Map<String, Object> before, Map<String, Object> after) {
        Map<String, Object> changes = new LinkedHashMap<>();
        for (Map.Entry<String, Object> entry : after.entrySet()) {
            Object previous = before.get(entry.getKey());
            if (!Objects.equals(previous, entry.getValue())) {
                Map<String, Object> change = new LinkedHashMap<>();
                change.put("from", previous);
                change.put("to", entry.getValue());
                changes.put(entry.getKey(), change);
            }
        }
        return changes;
    }
}
