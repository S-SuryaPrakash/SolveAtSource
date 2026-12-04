package com.example.resolveX.controller;

import java.time.Instant;

import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.example.resolveX.dto.AuditEventPageResponse;
import com.example.resolveX.entity.AuditAction;
import com.example.resolveX.entity.AuditEntityType;
import com.example.resolveX.service.AuditService;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;

/** Read-only access to the audit log; restricted to ADMIN in SecurityConfiguration. */
@RestController
@RequestMapping("/audit-events")
@Tag(name = "Audit log", description = "Administrator-only, read-only history of changes and sign-in attempts")
public class AuditEventController {

    private final AuditService auditService;

    public AuditEventController(AuditService auditService) {
        this.auditService = auditService;
    }

    @GetMapping
    @Operation(summary = "Search audit events", description = "Newest first. All filters are optional and combined with AND.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Audit events returned"),
            @ApiResponse(responseCode = "400", description = "Invalid filter or pagination parameter", content = @Content)
    })
    public AuditEventPageResponse search(
            @Parameter(description = "Kind of record", example = "INCIDENT") @RequestParam(required = false) AuditEntityType entityType,
            @Parameter(description = "ID of the record; history is kept even after the record is deleted", example = "42") @RequestParam(required = false) Long entityId,
            @Parameter(description = "User who performed the action", example = "2") @RequestParam(required = false) Long actorUserId,
            @Parameter(description = "Action", example = "INCIDENT_UPDATED") @RequestParam(required = false) AuditAction action,
            @Parameter(description = "Inclusive lower bound, ISO-8601 instant", example = "2026-12-01T00:00:00Z") @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @Parameter(description = "Exclusive upper bound, ISO-8601 instant", example = "2026-12-31T00:00:00Z") @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
            @Parameter(description = "Zero-based page number", example = "0") @RequestParam(defaultValue = "0") int page,
            @Parameter(description = "Events per page; maximum 100", example = "20") @RequestParam(defaultValue = "20") int size) {
        return auditService.search(entityType, entityId, actorUserId, action, from, to, page, size);
    }
}
