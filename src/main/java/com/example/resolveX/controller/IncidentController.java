package com.example.resolveX.controller;

import java.net.URI;
import jakarta.validation.Valid;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import com.example.resolveX.dto.IncidentAssignmentRequest;
import com.example.resolveX.dto.IncidentRequest;
import com.example.resolveX.dto.IncidentResponse;
import com.example.resolveX.dto.PaginatedIncidentResponse;
import com.example.resolveX.security.JwtPrincipal;
import com.example.resolveX.service.IncidentService;

@RestController
@RequestMapping({"/incident", "/incidents"})
@Tag(name = "Incidents", description = "Create, query, update, and delete incidents")
public class IncidentController {

    private final IncidentService incidentService;

    public IncidentController(IncidentService incidentService) {
        this.incidentService = incidentService;
    }

    @GetMapping
    @Operation(summary = "List incidents", description = "Filters incidents, then sorts, paginates, and optionally groups the current page.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Incidents returned"),
            @ApiResponse(responseCode = "400", description = "Invalid filter, pagination, sort, or group parameter", content = @Content)
    })
    public PaginatedIncidentResponse getAllIncidents(
            @Parameter(description = "Zero-based page number", example = "0") @RequestParam(defaultValue = "0") int page,
            @Parameter(description = "Number of incidents per page; maximum 50", example = "10") @RequestParam(defaultValue = "10") int size,
            @Parameter(description = "Exact status filter: New, Work In Progress, Solution Proposed, Closed, or Cancelled", example = "Work In Progress") @RequestParam(required = false) String status,
            @Parameter(description = "Exact priority filter: P4 - Low, P3 - Medium, P2 - High, or P1 - Critical", example = "P2 - High") @RequestParam(required = false) String priority,
            @Parameter(description = "Exact category filter", example = "NETWORK") @RequestParam(required = false) String category,
            @Parameter(description = "Case-insensitive \"title contains\" filter; * matches any characters (for example disk*full). Other characters, including % and _, match literally.", example = "outage") @RequestParam(required = false) String title,
            @Parameter(description = "Field used for sorting: id, title, description, status, priority, category, createdAt, or updatedAt", example = "createdAt") @RequestParam(defaultValue = "id") String sortBy,
            @Parameter(description = "Sort order: asc or desc", example = "desc") @RequestParam(defaultValue = "asc") String sortDirection,
            @Parameter(description = "Optional field used to group the current page; supports the same fields as sortBy", example = "priority") @RequestParam(required = false) String groupBy) {
        return incidentService.getAllIncidents(
                page, size, status, priority, category, title, sortBy, sortDirection, groupBy);
    }

    @GetMapping("/{id}")
    @Operation(summary = "Get an incident by ID")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Incident returned"),
            @ApiResponse(responseCode = "404", description = "Incident not found", content = @Content)
    })
    public IncidentResponse getIncidentById(@PathVariable Long id) {
        return incidentService.getIncidentById(id);
    }

    @PostMapping
    @Operation(summary = "Create an incident")
    @ApiResponses({
            @ApiResponse(responseCode = "201", description = "Incident created; Location points to /incidents/{id}", content = @Content(schema = @Schema(implementation = IncidentResponse.class))),
            @ApiResponse(responseCode = "400", description = "Request validation failed", content = @Content)
    })
    public ResponseEntity<IncidentResponse> createIncident(@Valid @RequestBody IncidentRequest request,
            @Parameter(hidden = true) @AuthenticationPrincipal JwtPrincipal principal) {
        IncidentResponse created = incidentService.createIncident(request, principal);
        // Always the canonical /incidents path, even when the legacy /incident route was used.
        URI location = ServletUriComponentsBuilder.fromCurrentContextPath()
                .path("/incidents/{id}")
                .buildAndExpand(created.id())
                .toUri();
        return ResponseEntity.created(location).body(created);
    }

    @PutMapping("/{id}")
    @Operation(summary = "Update an incident",
            description = "ADMIN and INCIDENT_MANAGER: any incident, including setting or clearing the Cancelled status. "
                    + "AGENT: incidents assigned to them, or unassigned incidents, which are then assigned to them; "
                    + "agents cannot cancel incidents or change cancelled ones.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Incident updated"),
            @ApiResponse(responseCode = "400", description = "Request validation failed", content = @Content),
            @ApiResponse(responseCode = "403", description = "Incident is assigned to another user, or the change requires a supervisor", content = @Content),
            @ApiResponse(responseCode = "404", description = "Incident not found", content = @Content)
    })
    public IncidentResponse updateIncident(@PathVariable Long id, @Valid @RequestBody IncidentRequest request,
            @Parameter(hidden = true) @AuthenticationPrincipal JwtPrincipal principal) {
        return incidentService.updateIncident(id, request, principal);
    }

    @PutMapping("/{id}/assignee")
    @Operation(summary = "Assign, claim, or unassign an incident",
            description = "ADMIN and INCIDENT_MANAGER: assign to any enabled ADMIN, INCIDENT_MANAGER, or AGENT, or unassign by sending {\"assigneeId\": null}; a body without assigneeId is rejected. "
                    + "AGENT: claim an unassigned incident (assigneeId = own ID) or release one assigned to them.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Assignment updated"),
            @ApiResponse(responseCode = "400", description = "Assignee is not an enabled ADMIN, INCIDENT_MANAGER, or AGENT", content = @Content),
            @ApiResponse(responseCode = "403", description = "Caller may not make this assignment", content = @Content),
            @ApiResponse(responseCode = "404", description = "Incident not found", content = @Content)
    })
    public IncidentResponse assignIncident(@PathVariable Long id, @RequestBody IncidentAssignmentRequest request,
            @Parameter(hidden = true) @AuthenticationPrincipal JwtPrincipal principal) {
        return incidentService.assignIncident(id, request.assigneeId(), principal);
    }

    @DeleteMapping("/{id}")
    @Operation(summary = "Permanently delete an incident",
            description = "ADMIN only. Reserved for purging data that must not be kept, such as secrets entered by mistake; "
                    + "set the status to Cancelled to retire duplicates or mistaken incidents. "
                    + "The audit log keeps who deleted it and when, plus its status, priority, category, and assignee; "
                    + "titles and descriptions are never stored in the audit log, so a purge removes them completely.")
    @ApiResponses({
            @ApiResponse(responseCode = "204", description = "Incident deleted"),
            @ApiResponse(responseCode = "404", description = "Incident not found", content = @Content)
    })
    public ResponseEntity<Void> deleteIncident(@PathVariable Long id) {
        incidentService.deleteIncident(id);
        return ResponseEntity.noContent().build();
    }
}
