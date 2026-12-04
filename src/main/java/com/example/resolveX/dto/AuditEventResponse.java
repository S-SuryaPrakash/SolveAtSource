package com.example.resolveX.dto;

import java.time.Instant;
import java.util.Map;

import com.example.resolveX.entity.AuditAction;
import com.example.resolveX.entity.AuditEntityType;
import com.example.resolveX.entity.AuditEvent;

public record AuditEventResponse(
        Long id,
        Instant occurredAt,
        Long actorUserId,
        String actorEmail,
        AuditAction action,
        AuditEntityType entityType,
        Long entityId,
        Map<String, Object> changes,
        Map<String, Object> details,
        String clientIp
) {

    public static AuditEventResponse from(AuditEvent event) {
        return new AuditEventResponse(
                event.getId(),
                event.getOccurredAt(),
                event.getActorUserId(),
                event.getActorEmail(),
                event.getAction(),
                event.getEntityType(),
                event.getEntityId(),
                event.getChanges(),
                event.getDetails(),
                event.getClientIp());
    }
}
