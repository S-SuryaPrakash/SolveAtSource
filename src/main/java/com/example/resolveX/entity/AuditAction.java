package com.example.resolveX.entity;

/** Audited actions, each tied to the kind of record it affects. */
public enum AuditAction {
    INCIDENT_CREATED(AuditEntityType.INCIDENT),
    INCIDENT_UPDATED(AuditEntityType.INCIDENT),
    INCIDENT_ASSIGNED(AuditEntityType.INCIDENT),
    INCIDENT_DELETED(AuditEntityType.INCIDENT),
    USER_CREATED(AuditEntityType.USER),
    USER_UPDATED(AuditEntityType.USER),
    LOGIN_SUCCEEDED(AuditEntityType.USER),
    LOGIN_FAILED(AuditEntityType.USER),
    /** First sign-in attempt rejected by a rate limit in a window; later rejections are not recorded. */
    LOGIN_THROTTLED(AuditEntityType.USER);

    private final AuditEntityType entityType;

    AuditAction(AuditEntityType entityType) {
        this.entityType = entityType;
    }

    public AuditEntityType entityType() {
        return entityType;
    }
}
