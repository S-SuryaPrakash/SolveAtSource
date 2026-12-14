package com.example.resolveX.service;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import com.example.resolveX.dto.IncidentGroupResponse;
import com.example.resolveX.dto.IncidentRequest;
import com.example.resolveX.dto.IncidentResponse;
import com.example.resolveX.dto.PaginatedIncidentResponse;
import com.example.resolveX.dto.UserSummary;
import com.example.resolveX.entity.AuditAction;
import com.example.resolveX.entity.Incident;
import com.example.resolveX.entity.IncidentPriority;
import com.example.resolveX.entity.IncidentStatus;
import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.exception.IncidentNotFoundException;
import com.example.resolveX.exception.IncidentVersionMismatchException;
import com.example.resolveX.exception.InvalidRequestException;
import com.example.resolveX.repository.IncidentRepository;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.security.JwtPrincipal;

@Service
public class IncidentService {

    private static final int MAX_PAGE_SIZE = 50;
    private static final char LIKE_ESCAPE = '\\';
    /** The only wildcard users type in searches; it matches any run of characters. */
    private static final char SEARCH_WILDCARD = '*';

    private final IncidentRepository incidentRepository;
    private final UserRepository userRepository;
    private final AuditService auditService;

    public IncidentService(IncidentRepository incidentRepository, UserRepository userRepository,
            AuditService auditService) {
        this.incidentRepository = incidentRepository;
        this.userRepository = userRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public PaginatedIncidentResponse getAllIncidents(int page, int size, String status, String priority,
            String category, String title, String sortBy, String sortDirection, String groupBy) {
        validatePagination(page, size);
        String normalizedSortBy = normalizeField(sortBy, "sortBy");
        String normalizedGroupBy = groupBy == null || groupBy.isBlank() ? null : normalizeField(groupBy, "groupBy");
        Sort.Direction direction = parseSortDirection(sortDirection);
        IncidentStatus statusFilter = status == null || status.isBlank() ? null : IncidentStatus.fromValue(status);
        IncidentPriority priorityFilter = priority == null || priority.isBlank() ? null : IncidentPriority.fromValue(priority);

        Specification<Incident> filters = hasEnumValue("status", statusFilter)
                .and(hasEnumValue("priority", priorityFilter))
                .and(hasExactValue("category", category))
                .and(titleContains(title));
        Sort sort = Sort.by(direction, normalizedSortBy).and(Sort.by(Sort.Direction.ASC, "id"));
        Page<Incident> incidentPage = incidentRepository.findAll(filters, PageRequest.of(page, size, sort));
        List<IncidentResponse> pageItems = incidentPage.getContent().stream().map(this::toResponse).toList();

        return new PaginatedIncidentResponse(pageItems, page, size, incidentPage.getTotalElements(),
                incidentPage.hasNext(), normalizedGroupBy == null ? null : groupIncidents(pageItems, normalizedGroupBy));
    }

    @Transactional(readOnly = true)
    public IncidentResponse getIncidentById(Long id) {
        return toResponse(findIncident(id));
    }

    /**
     * Creates an incident attributed to the caller. An AGENT's incident is assigned to them so it
     * has an owner from the start; a supervisor's (ADMIN or INCIDENT_MANAGER) stays unassigned until
     * it is explicitly assigned.
     *
     * @param actor the authenticated caller, taken from the security principal rather than the
     *              request body so callers cannot attribute incidents to others
     */
    @Transactional
    public IncidentResponse createIncident(IncidentRequest request, JwtPrincipal actor) {
        if (request != null && request.status() == IncidentStatus.CANCELLED) {
            throw new InvalidRequestException("A new incident cannot be created as Cancelled");
        }
        User creator = currentUser(actor);
        Incident incident = new Incident(
                request == null || request.title() == null ? "" : request.title(),
                request == null || request.description() == null ? "" : request.description(),
                request == null || request.status() == null ? IncidentStatus.NEW : request.status(),
                request == null || request.priority() == null ? IncidentPriority.P3_MEDIUM : request.priority(),
                request == null || request.category() == null || request.category().isBlank() ? "GENERAL" : request.category());
        incident.setCreatedBy(creator);
        if (actor.role() == UserRole.AGENT) {
            incident.setAssignedTo(creator);
        }
        Incident saved = incidentRepository.save(incident);
        auditService.record(AuditAction.INCIDENT_CREATED, saved.getId(), null, AuditSnapshots.of(saved));
        return toResponse(saved);
    }

    /**
     * Updates an incident's content. A supervisor may update any incident. An AGENT may update an
     * incident assigned to them, or an unassigned one, which they thereby claim; incidents assigned
     * to someone else are rejected with 403.
     *
     * <p>Cancelling is a supervisor decision: an AGENT can neither set the Cancelled status nor
     * change a cancelled incident.</p>
     *
     * @param expectedVersion the version the caller last read; the update is refused (412) if the
     *                        incident has changed since
     */
    @Transactional
    public IncidentResponse updateIncident(Long id, long expectedVersion, IncidentRequest request, JwtPrincipal actor) {
        Incident existing = lockIncident(id);
        requireVersion(existing, expectedVersion);
        Map<String, Object> before = AuditSnapshots.of(existing);
        if (!actor.role().supervisesIncidents()) {
            requireNotCancelled(existing);
            if (request != null && request.status() == IncidentStatus.CANCELLED) {
                throw new AccessDeniedException("Only an ADMIN or INCIDENT_MANAGER can cancel an incident");
            }
            if (existing.getAssignedTo() == null) {
                existing.setAssignedTo(currentUser(actor));
            } else if (!isAssignedTo(existing, actor)) {
                throw new AccessDeniedException("Incident " + id + " is assigned to another user");
            }
        }
        existing.setTitle(request == null || request.title() == null ? existing.getTitle() : request.title());
        existing.setDescription(request == null || request.description() == null ? existing.getDescription() : request.description());
        existing.setStatus(request == null || request.status() == null ? existing.getStatus() : request.status());
        existing.setPriority(request == null || request.priority() == null ? existing.getPriority() : request.priority());
        existing.setCategory(request == null || request.category() == null || request.category().isBlank() ? existing.getCategory() : request.category());
        // Flush now so @PreUpdate sets updatedAt before the response is built from this entity.
        Incident saved = incidentRepository.saveAndFlush(existing);
        auditService.recordChanges(AuditAction.INCIDENT_UPDATED, id, before, AuditSnapshots.of(saved));
        return toResponse(saved);
    }

    /**
     * Returns a user's open incidents to the unassigned queue, for when the account can no longer
     * work on them (disabled, or moved to a role that cannot hold incidents). Closed and cancelled
     * incidents keep their assignee as a record of who handled them. Each release is audited as a
     * reassignment by the current actor, with the reason in the details.
     *
     * @return the number of incidents released
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public int releaseOpenAssignments(User assignee, String reason) {
        List<Incident> open = incidentRepository.lockByAssigneeAndStatusIn(assignee, IncidentStatus.openStatuses());
        for (Incident incident : open) {
            Map<String, Object> before = AuditSnapshots.of(incident);
            incident.setAssignedTo(null);
            Incident saved = incidentRepository.saveAndFlush(incident);
            auditService.record(AuditAction.INCIDENT_ASSIGNED, saved.getId(),
                    AuditSnapshots.diff(before, AuditSnapshots.of(saved)), Map.of("reason", reason));
        }
        return open.size();
    }

    /**
     * Changes an incident's assignee ({@code null} unassigns it).
     *
     * <p>A supervisor (ADMIN or INCIDENT_MANAGER) may assign any incident to any enabled ADMIN,
     * INCIDENT_MANAGER or AGENT. An AGENT may only claim an unassigned incident for themselves or
     * release an incident assigned to them; reassigning someone else's incident requires a
     * supervisor.</p>
     *
     * @param expectedVersion the version the caller last read, or {@code null} to assign whatever the
     *                        current version is
     */
    @Transactional
    public IncidentResponse assignIncident(Long id, Long assigneeId, Long expectedVersion, JwtPrincipal actor) {
        Incident incident = lockIncident(id);
        requireVersion(incident, expectedVersion);
        Map<String, Object> before = AuditSnapshots.of(incident);
        if (!actor.role().supervisesIncidents()) {
            requireNotCancelled(incident);
            boolean claimingUnassigned = incident.getAssignedTo() == null && actor.userId().equals(assigneeId);
            boolean changingOwnAssignment = isAssignedTo(incident, actor)
                    && (assigneeId == null || actor.userId().equals(assigneeId));
            if (!claimingUnassigned && !changingOwnAssignment) {
                throw new AccessDeniedException("Agents may only claim unassigned incidents or release their own");
            }
        }
        incident.setAssignedTo(assigneeId == null ? null : assignableUser(assigneeId));
        // Flush now so @PreUpdate sets updatedAt before the response is built from this entity.
        Incident saved = incidentRepository.saveAndFlush(incident);
        auditService.recordChanges(AuditAction.INCIDENT_ASSIGNED, id, before, AuditSnapshots.of(saved));
        return toResponse(saved);
    }

    /** @param expectedVersion the version the caller last read, or {@code null} to delete regardless */
    @Transactional
    public void deleteIncident(Long id, Long expectedVersion) {
        Incident incident = lockIncident(id);
        requireVersion(incident, expectedVersion);
        // Keep the full record in the audit log: the row itself is gone after this.
        auditService.record(AuditAction.INCIDENT_DELETED, id, null, AuditSnapshots.of(incident));
        incidentRepository.delete(incident);
    }

    private Incident findIncident(Long id) {
        return incidentRepository.findById(id).orElseThrow(() -> new IncidentNotFoundException(id));
    }

    private Incident lockIncident(Long id) {
        return incidentRepository.lockById(id).orElseThrow(() -> new IncidentNotFoundException(id));
    }

    /**
     * Refuses a write based on an out-of-date copy. The row is already locked, so the version cannot
     * change between this check and the write.
     */
    private static void requireVersion(Incident incident, Long expectedVersion) {
        if (expectedVersion != null && expectedVersion != incident.getVersion()) {
            throw new IncidentVersionMismatchException(incident.getId(), expectedVersion, incident.getVersion());
        }
    }

    private static void requireNotCancelled(Incident incident) {
        if (incident.getStatus() == IncidentStatus.CANCELLED) {
            throw new AccessDeniedException("Incident " + incident.getId() + " is cancelled; only a supervisor can change it");
        }
    }

    private User currentUser(JwtPrincipal actor) {
        return userRepository.findById(actor.userId())
                .orElseThrow(() -> new IllegalStateException("Authenticated user " + actor.userId() + " no longer exists"));
    }

    private static boolean isAssignedTo(Incident incident, JwtPrincipal actor) {
        // Reading the identifier of a lazy association does not trigger a load.
        return incident.getAssignedTo() != null && actor.userId().equals(incident.getAssignedTo().getId());
    }

    /** Only enabled accounts that can work on incidents may be assigned them. */
    private User assignableUser(Long userId) {
        return userRepository.findById(userId)
                .filter(User::isEnabled)
                .filter(user -> user.getRole().canBeAssignedIncidents())
                .orElseThrow(() -> new InvalidRequestException(
                        "Assignee must be an enabled ADMIN, INCIDENT_MANAGER, or AGENT account"));
    }


    private void validatePagination(int page, int size) {
        if (page < 0) {
            throw new InvalidRequestException("Page number must be greater than or equal to 0");
        }
        if (size <= 0) {
            throw new InvalidRequestException("Page size must be greater than 0");
        }
        if (size > MAX_PAGE_SIZE) {
            throw new InvalidRequestException("Page size must not exceed 50");
        }
    }

    private Specification<Incident> hasExactValue(String field, String value) {
        return (root, query, criteriaBuilder) -> value == null || value.isBlank()
                ? criteriaBuilder.conjunction()
                : criteriaBuilder.equal(criteriaBuilder.lower(root.get(field)), value.trim().toLowerCase(Locale.ROOT));
    }

    private Specification<Incident> hasEnumValue(String field, Enum<?> value) {
        return (root, query, criteriaBuilder) -> value == null
                ? criteriaBuilder.conjunction()
                : criteriaBuilder.equal(root.get(field), value);
    }

    /**
     * Case-insensitive "title contains" filter. {@value #SEARCH_WILDCARD} in the search text matches
     * any run of characters, so {@code disk*full} finds "disk-full" and "disk full"; every other
     * character, including SQL's own {@code %} and {@code _}, matches only itself.
     */
    private Specification<Incident> titleContains(String title) {
        return (root, query, criteriaBuilder) -> title == null || title.isBlank()
                ? criteriaBuilder.conjunction()
                : criteriaBuilder.like(criteriaBuilder.lower(root.get("title")),
                        containsPattern(title.trim().toLowerCase(Locale.ROOT)), LIKE_ESCAPE);
    }

    /** Builds a LIKE pattern for "contains", where only {@value #SEARCH_WILDCARD} acts as a wildcard. */
    static String containsPattern(String search) {
        StringBuilder pattern = new StringBuilder(search.length() + 8).append('%');
        for (char character : search.toCharArray()) {
            if (character == SEARCH_WILDCARD) {
                pattern.append('%');
            } else {
                if (character == LIKE_ESCAPE || character == '%' || character == '_') {
                    pattern.append(LIKE_ESCAPE);
                }
                pattern.append(character);
            }
        }
        return pattern.append('%').toString();
    }

    private Sort.Direction parseSortDirection(String sortDirection) {
        return Sort.Direction.fromOptionalString(sortDirection)
                .orElseThrow(() -> new InvalidRequestException("sortDirection must be either asc or desc"));
    }

    private List<IncidentGroupResponse> groupIncidents(List<IncidentResponse> incidentsToGroup, String groupBy) {
        Map<String, List<IncidentResponse>> groups = new LinkedHashMap<>();
        for (IncidentResponse incident : incidentsToGroup) {
            String groupValue = switch (groupBy) {
                case "id" -> String.valueOf(incident.id());
                case "title" -> incident.title();
                case "description" -> incident.description();
                case "status" -> incident.status().getDisplayValue();
                case "priority" -> incident.priority().getDisplayValue();
                case "category" -> incident.category();
                case "createdAt" -> String.valueOf(incident.createdAt());
                case "updatedAt" -> String.valueOf(incident.updatedAt());
                default -> throw unsupportedField("groupBy");
            };
            groups.computeIfAbsent(groupValue == null ? "" : groupValue, ignored -> new java.util.ArrayList<>()).add(incident);
        }
        return groups.entrySet().stream()
                .map(entry -> new IncidentGroupResponse(entry.getKey(), List.copyOf(entry.getValue())))
                .toList();
    }

    private String normalizeField(String field, String parameterName) {
        String normalizedField = field == null || field.isBlank() ? "id" : field.trim().toLowerCase(Locale.ROOT);
        return switch (normalizedField) {
            case "id", "title", "description", "status", "priority", "category" -> normalizedField;
            case "createdat" -> "createdAt";
            case "updatedat" -> "updatedAt";
            default -> throw unsupportedField(parameterName);
        };
    }

    private InvalidRequestException unsupportedField(String parameterName) {
        return new InvalidRequestException(parameterName
                + " must be one of: id, title, description, status, priority, category, createdAt, updatedAt");
    }

    private IncidentResponse toResponse(Incident incident) {
        return new IncidentResponse(
                incident.getId(),
                incident.getTitle(),
                incident.getDescription(),
                incident.getStatus(),
                incident.getPriority(),
                incident.getCategory(),
                UserSummary.from(incident.getCreatedBy()),
                UserSummary.from(incident.getAssignedTo()),
                incident.getCreatedAt(),
                incident.getUpdatedAt(),
                incident.getVersion());
    }
}
