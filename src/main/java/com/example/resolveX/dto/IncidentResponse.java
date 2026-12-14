package com.example.resolveX.dto;

import java.time.Instant;

import com.example.resolveX.entity.IncidentPriority;
import com.example.resolveX.entity.IncidentStatus;

import io.swagger.v3.oas.annotations.media.Schema;

public record IncidentResponse(
        Long id,
        String title,
        String description,
        IncidentStatus status,
        IncidentPriority priority,
        String category,
        UserSummary createdBy,
        UserSummary assignedTo,
        @Schema(description = "When the incident was created, in UTC", example = "2026-12-04T18:14:53.694324Z")
        Instant createdAt,
        @Schema(description = "When the incident was last changed, in UTC", example = "2026-12-04T18:14:53.694324Z")
        Instant updatedAt,
        @Schema(description = "Goes up by one on every change. Also returned as the ETag header; send it back as "
                + "If-Match when updating, so an edit made from an out-of-date copy is refused.", example = "0")
        long version
) {
}
