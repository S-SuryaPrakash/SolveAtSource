package com.example.resolveX.entity;

import java.time.Instant;
import java.util.Map;

import org.hibernate.annotations.Immutable;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * One audited action. Rows are insert-only: the entity is immutable in Hibernate and the database
 * rejects updates and deletes (V7 migration).
 */
@Entity
@Immutable
@Table(name = "audit_events")
public class AuditEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Instant occurredAt;

    private Long actorUserId;

    @Column(length = 320)
    private String actorEmail;

    @Column(nullable = false, length = 50)
    @Enumerated(EnumType.STRING)
    private AuditAction action;

    @Column(nullable = false, length = 30)
    @Enumerated(EnumType.STRING)
    private AuditEntityType entityType;

    private Long entityId;

    /** Field-level changes: {@code {"field": {"from": old, "to": new}}}. */
    @JdbcTypeCode(SqlTypes.JSON)
    private Map<String, Object> changes;

    /** Context, such as the full record on create/delete or the outcome of a login attempt. */
    @JdbcTypeCode(SqlTypes.JSON)
    private Map<String, Object> details;

    @Column(length = 45)
    private String clientIp;

    protected AuditEvent() {
    }

    public AuditEvent(Instant occurredAt, Long actorUserId, String actorEmail, AuditAction action, Long entityId,
            Map<String, Object> changes, Map<String, Object> details, String clientIp) {
        this.occurredAt = occurredAt;
        this.actorUserId = actorUserId;
        this.actorEmail = actorEmail;
        this.action = action;
        this.entityType = action.entityType();
        this.entityId = entityId;
        this.changes = changes;
        this.details = details;
        this.clientIp = clientIp;
    }

    public Long getId() {
        return id;
    }

    public Instant getOccurredAt() {
        return occurredAt;
    }

    public Long getActorUserId() {
        return actorUserId;
    }

    public String getActorEmail() {
        return actorEmail;
    }

    public AuditAction getAction() {
        return action;
    }

    public AuditEntityType getEntityType() {
        return entityType;
    }

    public Long getEntityId() {
        return entityId;
    }

    public Map<String, Object> getChanges() {
        return changes;
    }

    public Map<String, Object> getDetails() {
        return details;
    }

    public String getClientIp() {
        return clientIp;
    }
}
