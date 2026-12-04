package com.example.resolveX.service;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Sort;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.example.resolveX.dto.AssignableUserResponse;
import com.example.resolveX.dto.CreateUserRequest;
import com.example.resolveX.dto.UpdateUserRequest;
import com.example.resolveX.dto.UserResponse;
import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.exception.UserConflictException;
import com.example.resolveX.exception.UserNotFoundException;
import com.example.resolveX.repository.UserRepository;

/** Administrator-only account provisioning and maintenance. */
@Service
public class UserService {

    static final String EMAIL_IN_USE = "Email is already in use";
    static final String RESERVED_ACCOUNT = "The Historical Import account is reserved and cannot be modified";
    static final String LAST_ADMIN = "At least one enabled ADMIN account must remain";

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public UserService(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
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

        User user = new User(request.name().trim(), email, passwordEncoder.encode(request.password()), request.role());
        try {
            // Flush now so a concurrent insert of the same email surfaces here as a conflict.
            return UserResponse.from(userRepository.saveAndFlush(user));
        } catch (DataIntegrityViolationException exception) {
            throw new UserConflictException(EMAIL_IN_USE);
        }
    }

    /**
     * Replaces a user's name, role, and enabled state.
     *
     * <p>Changes take effect on the user's next request, because the JWT filter reloads the
     * account on every request.</p>
     */
    @Transactional
    public UserResponse updateUser(Long id, UpdateUserRequest request) {
        // Lock enabled ADMIN rows before reading the target so concurrent demotions are serialized.
        List<User> enabledAdmins = userRepository.lockEnabledByRole(UserRole.ADMIN);
        User user = findUser(id);

        if (User.HISTORICAL_IMPORT_EMAIL.equals(user.getEmail())) {
            throw new UserConflictException(RESERVED_ACCOUNT);
        }

        boolean losesAdminAccess = user.getRole() == UserRole.ADMIN && user.isEnabled()
                && (request.role() != UserRole.ADMIN || !request.enabled());
        if (losesAdminAccess && enabledAdmins.size() <= 1) {
            throw new UserConflictException(LAST_ADMIN);
        }

        user.setName(request.name().trim());
        user.setRole(request.role());
        user.setEnabled(request.enabled());
        return UserResponse.from(userRepository.saveAndFlush(user));
    }

    private User findUser(Long id) {
        return userRepository.findById(id).orElseThrow(() -> new UserNotFoundException(id));
    }
}
