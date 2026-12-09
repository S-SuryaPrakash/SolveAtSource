package com.example.resolveX.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

import io.swagger.v3.oas.annotations.media.Schema;

/**
 * Body for changing an incident's assignee.
 *
 * <p>{@code assigneeId} must be present: {@code {"assigneeId": null}} unassigns, while {@code {}} or a
 * misspelled field is rejected, so a malformed request can never silently unassign an incident.</p>
 */
public record IncidentAssignmentRequest(
        @JsonProperty(required = true)
        @Schema(description = "User ID of the new assignee, or null to unassign the incident. Required.",
                example = "2", nullable = true, requiredMode = Schema.RequiredMode.REQUIRED)
        Long assigneeId
) {
}
