package com.example.resolveX.dto;

import java.time.LocalDateTime;

import com.example.resolveX.entity.IncidentPriority;
import com.example.resolveX.entity.IncidentStatus;

public record IncidentResponse(
        Long id,
        String title,
        String description,
        IncidentStatus status,
        IncidentPriority priority,
        String category,
        UserSummary createdBy,
        UserSummary assignedTo,
        LocalDateTime createdAt,
        LocalDateTime updatedAt
) {
}
