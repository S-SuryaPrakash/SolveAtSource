package com.example.resolveX.dto;

import io.swagger.v3.oas.annotations.media.Schema;

/** Body for changing an incident's assignee. */
public record IncidentAssignmentRequest(
        @Schema(description = "User ID of the new assignee, or null to unassign the incident", example = "2", nullable = true)
        Long assigneeId
) {
}
