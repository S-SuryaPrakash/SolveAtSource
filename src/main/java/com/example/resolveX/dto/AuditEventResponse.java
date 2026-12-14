package com.example.resolveX.dto;

import java.time.Instant;
import java.util.Map;

import com.example.resolveX.entity.AuditAction;
import com.example.resolveX.entity.AuditEntityType;
import com.example.resolveX.entity.AuditEvent;

import io.swagger.v3.oas.annotations.media.Schema;

public record AuditEventResponse(
        Long id,
        @Schema(description = "When the action happened, in UTC", example = "2026-12-04T18:14:53.694324Z")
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
