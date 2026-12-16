package com.example.resolveX.service;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Sort;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.example.resolveX.dto.AssignableUserResponse;
import com.example.resolveX.dto.CreateUserRequest;
import com.example.resolveX.dto.UpdateUserRequest;
import com.example.resolveX.dto.UserResponse;
import com.example.resolveX.entity.AuditAction;
import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.exception.InvalidRequestException;
import com.example.resolveX.exception.UserConflictException;
import com.example.resolveX.exception.UserNotFoundException;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.security.PasswordScreen;

/** Administrator-only account provisioning and maintenance. */
@Service
public class UserService {

    static final String EMAIL_IN_USE = "Email is already in use";
    static final String RESERVED_ACCOUNT = "The Historical Import account is reserved and cannot be modified";
    static final String LAST_ADMIN = "At least one enabled ADMIN account must remain";

    /** Audit reasons for returning a user's open incidents to the unassigned queue. */
    static final String ASSIGNEE_DISABLED = "ASSIGNEE_DISABLED";
    static final String ASSIGNEE_ROLE_CANNOT_HOLD_INCIDENTS = "ASSIGNEE_ROLE_CANNOT_HOLD_INCIDENTS";

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditService auditService;
    private final IncidentService incidentService;
    private final PasswordScreen passwordScreen;

    public UserService(UserRepository userRepository, PasswordEncoder passwordEncoder, AuditService auditService,
            IncidentService incidentService, PasswordScreen passwordScreen) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.auditService = auditService;
        this.incidentService = incidentService;
        this.passwordScreen = passwordScreen;
    }

    @Transactional(readOnly = true)
    public List<UserResponse> getAllUsers() {
        return userRepository.findAll(Sort.by("id")).stream().map(UserResponse::from).toList();
    }

    /** Enabled accounts whose role can be assigned incidents, sorted by name for pickers. */
    @Transactional(readOnly = true)
    public List<AssignableUserResponse> getAssignableUsers() {
        List<UserRole> assignableRoles = Arrays.stream(UserRole.values())
                .filter(UserRole::canBeAssignedIncidents)
                .toList();
        return userRepository.findByEnabledTrueAndRoleIn(assignableRoles, Sort.by("name", "id")).stream()
                .map(AssignableUserResponse::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public UserResponse getUserById(Long id) {
        return UserResponse.from(findUser(id));
    }

    @Transactional
    public UserResponse createUser(CreateUserRequest request) {
        String email = request.email().trim().toLowerCase(Locale.ROOT);
        if (userRepository.existsByEmail(email)) {
            throw new UserConflictException(EMAIL_IN_USE);
        }
        passwordScreen.problemWith(request.password(), email).ifPresent(problem -> {
            throw new InvalidRequestException(problem);
        });

        User user = new User(request.name().trim(), email, passwordEncoder.encode(request.password()), request.role());
        try {
            // Flush now so a concurrent insert of the same email surfaces here as a conflict.
            user = userRepository.saveAndFlush(user);
        } catch (DataIntegrityViolationException exception) {
            throw new UserConflictException(EMAIL_IN_USE);
        }
        auditService.record(AuditAction.USER_CREATED, user.getId(), null, AuditSnapshots.of(user));
        return UserResponse.from(user);
    }

    /**
     * Replaces a user's name, role, and enabled state.
     *
     * <p>Changes take effect on the user's next request, because the JWT filter reloads the
     * account on every request. If the change means the user can no longer hold incidents
     * (disabled, or moved to VIEWER), their open incidents return to the unassigned queue so
     * supervisors can see and reassign them.</p>
     */
    @Transactional
    public UserResponse updateUser(Long id, UpdateUserRequest request) {
        // Lock enabled ADMIN rows before reading the target so concurrent demotions are serialized.
        List<User> enabledAdmins = userRepository.lockEnabledByRole(UserRole.ADMIN);
        // Lock the target too: incident assignment takes a shared lock on the assignee's row, so an
        // assignment in progress finishes first (and its incident is then released below), and one
        // that starts later sees the new state and refuses.
        User user = userRepository.lockById(id).orElseThrow(() -> new UserNotFoundException(id));

        if (User.HISTORICAL_IMPORT_EMAIL.equals(user.getEmail())) {
            throw new UserConflictException(RESERVED_ACCOUNT);
        }

        boolean losesAdminAccess = user.getRole() == UserRole.ADMIN && user.isEnabled()
                && (request.role() != UserRole.ADMIN || !request.enabled());
        if (losesAdminAccess && enabledAdmins.size() <= 1) {
            throw new UserConflictException(LAST_ADMIN);
        }

        Map<String, Object> before = AuditSnapshots.of(user);
        boolean couldHoldIncidents = canHoldIncidents(user.isEnabled(), user.getRole());
        user.setName(request.name().trim());
        user.setRole(request.role());
        user.setEnabled(request.enabled());
        User saved = userRepository.saveAndFlush(user);
        auditService.recordChanges(AuditAction.USER_UPDATED, id, before, AuditSnapshots.of(saved));
        if (couldHoldIncidents && !canHoldIncidents(saved.isEnabled(), saved.getRole())) {
            // Otherwise their open incidents would sit with an account nobody can act through.
            incidentService.releaseOpenAssignments(saved,
                    saved.isEnabled() ? ASSIGNEE_ROLE_CANNOT_HOLD_INCIDENTS : ASSIGNEE_DISABLED);
        }
        return UserResponse.from(saved);
    }

    private static boolean canHoldIncidents(boolean enabled, UserRole role) {
        return enabled && role.canBeAssignedIncidents();
    }

    private User findUser(Long id) {
        return userRepository.findById(id).orElseThrow(() -> new UserNotFoundException(id));
    }
}
