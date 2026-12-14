package com.example.resolveX.controller;

import java.net.URI;
import jakarta.validation.Valid;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.enums.ParameterIn;
import io.swagger.v3.oas.annotations.headers.Header;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import com.example.resolveX.dto.IncidentAssignmentRequest;
import com.example.resolveX.dto.IncidentRequest;
import com.example.resolveX.dto.IncidentResponse;
import com.example.resolveX.dto.PaginatedIncidentResponse;
import com.example.resolveX.exception.PreconditionRequiredException;
import com.example.resolveX.security.JwtPrincipal;
import com.example.resolveX.service.IncidentService;

@RestController
@RequestMapping({"/incident", "/incidents"})
@Tag(name = "Incidents", description = "Create, query, update, and delete incidents")
public class IncidentController {

    private static final String ETAG_DESCRIPTION = "The incident's version, for example \"3\"; send it back as If-Match when changing it";
    private static final String IF_MATCH_DESCRIPTION = "The ETag (version) from your last read of this incident, for example \"3\". "
            + "If the incident has changed since, the request is refused with 412 and you should reload it.";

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
            @ApiResponse(responseCode = "200", description = "Incident returned",
                    headers = @Header(name = HttpHeaders.ETAG, description = ETAG_DESCRIPTION)),
            @ApiResponse(responseCode = "304", description = "Not modified: If-None-Match already names the current version", content = @Content),
            @ApiResponse(responseCode = "404", description = "Incident not found", content = @Content)
    })
    public ResponseEntity<IncidentResponse> getIncidentById(@PathVariable Long id) {
        // Spring answers 304 itself when If-None-Match matches this ETag.
        return withETag(ResponseEntity.ok(), incidentService.getIncidentById(id));
    }

    @PostMapping
    @Operation(summary = "Create an incident")
    @ApiResponses({
            @ApiResponse(responseCode = "201", description = "Incident created; Location points to /incidents/{id}",
                    headers = @Header(name = HttpHeaders.ETAG, description = ETAG_DESCRIPTION),
                    content = @Content(schema = @Schema(implementation = IncidentResponse.class))),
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
        return withETag(ResponseEntity.created(location), created);
    }

    @PutMapping("/{id}")
    @Operation(summary = "Update an incident",
            description = "ADMIN and INCIDENT_MANAGER: any incident, including setting or clearing the Cancelled status. "
                    + "AGENT: incidents assigned to them, or unassigned incidents, which are then assigned to them; "
                    + "agents cannot cancel incidents or change cancelled ones. "
                    + "Requires If-Match with the version you last read, so you cannot overwrite a change you have not seen.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Incident updated",
                    headers = @Header(name = HttpHeaders.ETAG, description = ETAG_DESCRIPTION)),
            @ApiResponse(responseCode = "400", description = "Request validation failed, or If-Match is not a version", content = @Content),
            @ApiResponse(responseCode = "403", description = "Incident is assigned to another user, or the change requires a supervisor", content = @Content),
            @ApiResponse(responseCode = "404", description = "Incident not found", content = @Content),
            @ApiResponse(responseCode = "412", description = "The incident has changed since your version; reload it and try again", content = @Content),
            @ApiResponse(responseCode = "428", description = "If-Match is missing", content = @Content)
    })
    public ResponseEntity<IncidentResponse> updateIncident(@PathVariable Long id,
            @Parameter(in = ParameterIn.HEADER, name = HttpHeaders.IF_MATCH, required = true, description = IF_MATCH_DESCRIPTION, example = "\"0\"")
            @RequestHeader(name = HttpHeaders.IF_MATCH, required = false) String ifMatch,
            @Valid @RequestBody IncidentRequest request,
            @Parameter(hidden = true) @AuthenticationPrincipal JwtPrincipal principal) {
        Long expectedVersion = IncidentETags.expectedVersion(ifMatch);
        if (expectedVersion == null) {
            throw new PreconditionRequiredException("If-Match is required: send the ETag from your last read of incident "
                    + id + ", for example If-Match: \"3\"");
        }
        return withETag(ResponseEntity.ok(), incidentService.updateIncident(id, expectedVersion, request, principal));
    }

    @PutMapping("/{id}/assignee")
    @Operation(summary = "Assign, claim, or unassign an incident",
            description = "ADMIN and INCIDENT_MANAGER: assign to any enabled ADMIN, INCIDENT_MANAGER, or AGENT, or unassign by sending {\"assigneeId\": null}; a body without assigneeId is rejected. "
                    + "AGENT: claim an unassigned incident (assigneeId = own ID) or release one assigned to them. "
                    + "If-Match is optional here; when sent, the assignment is refused if the incident has changed since.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Assignment updated",
                    headers = @Header(name = HttpHeaders.ETAG, description = ETAG_DESCRIPTION)),
            @ApiResponse(responseCode = "400", description = "Assignee is not an enabled ADMIN, INCIDENT_MANAGER, or AGENT, or If-Match is not a version", content = @Content),
            @ApiResponse(responseCode = "403", description = "Caller may not make this assignment", content = @Content),
            @ApiResponse(responseCode = "404", description = "Incident not found", content = @Content),
            @ApiResponse(responseCode = "412", description = "The incident has changed since the If-Match version", content = @Content)
    })
    public ResponseEntity<IncidentResponse> assignIncident(@PathVariable Long id,
            @Parameter(in = ParameterIn.HEADER, name = HttpHeaders.IF_MATCH, description = IF_MATCH_DESCRIPTION, example = "\"0\"")
            @RequestHeader(name = HttpHeaders.IF_MATCH, required = false) String ifMatch,
            @RequestBody IncidentAssignmentRequest request,
            @Parameter(hidden = true) @AuthenticationPrincipal JwtPrincipal principal) {
        return withETag(ResponseEntity.ok(), incidentService.assignIncident(
                id, request.assigneeId(), IncidentETags.expectedVersion(ifMatch), principal));
    }

    @DeleteMapping("/{id}")
    @Operation(summary = "Permanently delete an incident",
            description = "ADMIN only. Reserved for purging data that must not be kept, such as secrets entered by mistake; "
                    + "set the status to Cancelled to retire duplicates or mistaken incidents. "
                    + "The audit log keeps who deleted it and when, plus its status, priority, category, and assignee; "
                    + "titles and descriptions are never stored in the audit log, so a purge removes them completely. "
                    + "If-Match is optional; when sent, the delete is refused if the incident has changed since.")
    @ApiResponses({
            @ApiResponse(responseCode = "204", description = "Incident deleted"),
            @ApiResponse(responseCode = "400", description = "If-Match is not a version", content = @Content),
            @ApiResponse(responseCode = "404", description = "Incident not found", content = @Content),
            @ApiResponse(responseCode = "412", description = "The incident has changed since the If-Match version", content = @Content)
    })
    public ResponseEntity<Void> deleteIncident(@PathVariable Long id,
            @Parameter(in = ParameterIn.HEADER, name = HttpHeaders.IF_MATCH, description = IF_MATCH_DESCRIPTION, example = "\"0\"")
            @RequestHeader(name = HttpHeaders.IF_MATCH, required = false) String ifMatch) {
        incidentService.deleteIncident(id, IncidentETags.expectedVersion(ifMatch));
        return ResponseEntity.noContent().build();
    }

    private static ResponseEntity<IncidentResponse> withETag(ResponseEntity.BodyBuilder response, IncidentResponse incident) {
        return response.eTag(IncidentETags.of(incident.version())).body(incident);
    }
}
