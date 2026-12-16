package com.example.resolveX.entity;

/** Audited actions, each tied to the kind of record it affects. */
public enum AuditAction {
    INCIDENT_CREATED(AuditEntityType.INCIDENT),
    INCIDENT_UPDATED(AuditEntityType.INCIDENT),
    INCIDENT_ASSIGNED(AuditEntityType.INCIDENT),
    INCIDENT_DELETED(AuditEntityType.INCIDENT),
    USER_CREATED(AuditEntityType.USER),
    USER_UPDATED(AuditEntityType.USER),
    /** A user changed their own password; their other sessions were ended. */
    PASSWORD_CHANGED(AuditEntityType.USER),
    /** An ADMIN set a new password for another user, ending that user's sessions. */
    PASSWORD_RESET(AuditEntityType.USER),
    /** A password change was refused because the current password was wrong. */
    PASSWORD_CHANGE_FAILED(AuditEntityType.USER),
    LOGIN_SUCCEEDED(AuditEntityType.USER),
    LOGIN_FAILED(AuditEntityType.USER),
    /** First sign-in attempt rejected by a rate limit in a window; later rejections are not recorded. */
    LOGIN_THROTTLED(AuditEntityType.USER),
    /** An authenticated caller was refused (HTTP 403), for example acting on another agent's incident. */
    ACCESS_DENIED(AuditEntityType.REQUEST),
    /** A bearer token was presented but rejected (HTTP 401): forged, expired, malformed, or for a disabled account. */
    TOKEN_REJECTED(AuditEntityType.REQUEST);

    private final AuditEntityType entityType;

    AuditAction(AuditEntityType entityType) {
        this.entityType = entityType;
    }

    public AuditEntityType entityType() {
        return entityType;
    }
}
