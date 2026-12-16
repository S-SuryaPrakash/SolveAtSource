package com.example.resolveX.service;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import com.example.resolveX.dto.AuditEventPageResponse;
import com.example.resolveX.dto.AuditEventResponse;
import com.example.resolveX.entity.AuditAction;
import com.example.resolveX.entity.AuditEntityType;
import com.example.resolveX.entity.AuditEvent;
import com.example.resolveX.entity.User;
import com.example.resolveX.exception.InvalidRequestException;
import com.example.resolveX.repository.AuditEventRepository;
import com.example.resolveX.security.ClientAddress;
import com.example.resolveX.security.JwtPrincipal;
import com.example.resolveX.security.LoginRateLimiter;

/**
 * Records and queries audit events.
 *
 * <p>Changes are recorded inside the transaction that makes them ({@link Propagation#MANDATORY}):
 * if the audit row cannot be written, the change rolls back, so no change goes unrecorded and
 * failed or rejected operations leave no misleading entries. Login attempts and refused requests
 * are the exception; they are written in their own transaction so they are kept.</p>
 */
@Service
public class AuditService {

    private static final int MAX_PAGE_SIZE = 100;
    private static final int MAX_EMAIL_LENGTH = 320;

    /** Why a login failed. Visible only to ADMINs through the audit log, never to the caller. */
    public enum LoginFailureReason {
        UNKNOWN_EMAIL,
        ACCOUNT_DISABLED,
        INVALID_PASSWORD
    }

    private final AuditEventRepository auditEventRepository;

    public AuditService(AuditEventRepository auditEventRepository) {
        this.auditEventRepository = auditEventRepository;
    }

    /** Records an action by the authenticated caller (or the system, when there is none). */
    @Transactional(propagation = Propagation.MANDATORY)
    public void record(AuditAction action, Long entityId, Map<String, Object> changes, Map<String, Object> details) {
        JwtPrincipal actor = currentActor();
        save(action, entityId, actor == null ? null : actor.userId(), actor == null ? null : actor.email(),
                changes, details);
    }

    /** Records the fields that differ between two snapshots; does nothing when none changed. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void recordChanges(AuditAction action, Long entityId, Map<String, Object> before, Map<String, Object> after) {
        Map<String, Object> changes = AuditSnapshots.diff(before, after);
        if (!changes.isEmpty()) {
            record(action, entityId, changes, null);
        }
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordLoginSucceeded(User user) {
        save(AuditAction.LOGIN_SUCCEEDED, user.getId(), user.getId(), user.getEmail(), null, null);
    }

    /**
     * Records a failed login. The actor is left empty because the caller was not authenticated; the
     * targeted account, if it exists, is the entity, and the attempted email is kept in details.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordLoginFailed(String attemptedEmail, User targetedAccount, LoginFailureReason reason) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("attemptedEmail", truncate(attemptedEmail));
        details.put("reason", reason.name());
        save(AuditAction.LOGIN_FAILED, targetedAccount == null ? null : targetedAccount.getId(), null, null,
                null, details);
    }

    /**
     * Records a refused password change (wrong current password). Written in its own transaction so
     * it is kept although the request fails; repeated failures may mean a stolen token is being used
     * to guess the password.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordPasswordChangeFailed(User user) {
        JwtPrincipal actor = currentActor();
        save(AuditAction.PASSWORD_CHANGE_FAILED, user.getId(), actor == null ? null : actor.userId(),
                actor == null ? null : actor.email(), null, Map.of("reason", "WRONG_CURRENT_PASSWORD"));
    }

    /** Records that sign-in was throttled. Written once per limited key and window, not per request. */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordLoginThrottled(String attemptedEmail, LoginRateLimiter.Scope scope) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("attemptedEmail", truncate(attemptedEmail));
        details.put("limit", scope.name());
        save(AuditAction.LOGIN_THROTTLED, null, null, null, null, details);
    }

    /**
     * Records a refused request (403 or rejected bearer token). Runs in its own transaction because
     * it is called from security handlers, outside any business transaction. The actor is the
     * authenticated caller, if any.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordRejectedRequest(AuditAction action, Map<String, Object> details) {
        JwtPrincipal actor = currentActor();
        save(action, null, actor == null ? null : actor.userId(), actor == null ? null : actor.email(),
                null, details);
    }

    @Transactional(readOnly = true)
    public AuditEventPageResponse search(AuditEntityType entityType, Long entityId, Long actorUserId,
            AuditAction action, Instant from, Instant to, int page, int size) {
        if (page < 0) {
            throw new InvalidRequestException("Page number must be greater than or equal to 0");
        }
        if (size <= 0 || size > MAX_PAGE_SIZE) {
            throw new InvalidRequestException("Page size must be between 1 and " + MAX_PAGE_SIZE);
        }
        if (from != null && to != null && from.isAfter(to)) {
            throw new InvalidRequestException("from must not be after to");
        }

        Specification<AuditEvent> filters = equalTo("entityType", entityType)
                .and(equalTo("entityId", entityId))
                .and(equalTo("actorUserId", actorUserId))
                .and(equalTo("action", action))
                .and((root, query, cb) -> from == null ? cb.conjunction() : cb.greaterThanOrEqualTo(root.get("occurredAt"), from))
                .and((root, query, cb) -> to == null ? cb.conjunction() : cb.lessThan(root.get("occurredAt"), to));
        Sort newestFirst = Sort.by(Sort.Direction.DESC, "occurredAt").and(Sort.by(Sort.Direction.DESC, "id"));
        Page<AuditEvent> events = auditEventRepository.findAll(filters, PageRequest.of(page, size, newestFirst));

        List<AuditEventResponse> items = events.getContent().stream().map(AuditEventResponse::from).toList();
        return new AuditEventPageResponse(items, page, size, events.getTotalElements(), events.hasNext());
    }

    private void save(AuditAction action, Long entityId, Long actorUserId, String actorEmail,
            Map<String, Object> changes, Map<String, Object> details) {
        auditEventRepository.save(new AuditEvent(Instant.now(), actorUserId, actorEmail, action, entityId,
                changes, details, ClientAddress.current()));
    }

    private static Specification<AuditEvent> equalTo(String field, Object value) {
        return (root, query, cb) -> value == null ? cb.conjunction() : cb.equal(root.get(field), value);
    }

    private static JwtPrincipal currentActor() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return authentication != null && authentication.getPrincipal() instanceof JwtPrincipal principal
                ? principal
                : null;
    }

    private static String truncate(String email) {
        return email == null || email.length() <= MAX_EMAIL_LENGTH ? email : email.substring(0, MAX_EMAIL_LENGTH);
    }
}
