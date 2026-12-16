package com.example.resolveX.service;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import com.example.resolveX.dto.AuthResponse;
import com.example.resolveX.dto.ChangePasswordRequest;
import com.example.resolveX.dto.ResetPasswordRequest;
import com.example.resolveX.dto.UserResponse;
import com.example.resolveX.entity.AuditAction;
import com.example.resolveX.entity.User;
import com.example.resolveX.exception.InvalidRequestException;
import com.example.resolveX.exception.UserConflictException;
import com.example.resolveX.exception.UserNotFoundException;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.security.ClientAddress;
import com.example.resolveX.security.JwtPrincipal;
import com.example.resolveX.security.JwtService;
import com.example.resolveX.security.LoginRateLimiter;
import com.example.resolveX.security.PasswordPolicy;
import com.example.resolveX.security.PasswordScreen;

/**
 * Password changes by the account holder and resets by an administrator. Both end every existing
 * session of the account (see {@link User#changePassword(String)}).
 *
 * <p>The methods are deliberately not {@code @Transactional}: BCrypt is slow by design, so the
 * hashing happens first and only the short write runs in a transaction, as in sign-in.</p>
 */
@Service
public class PasswordService {

    static final String WRONG_CURRENT_PASSWORD = "Current password is incorrect";
    static final String SAME_PASSWORD = "New password must be different from the current password";
    static final String USE_SELF_SERVICE = "Use PUT /users/me/password to change your own password";
    static final String CHANGED_MEANWHILE =
            "Your password was changed while this request was in progress; sign in again";

    private static final String BEARER_TOKEN_TYPE = "Bearer";

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuditService auditService;
    private final LoginRateLimiter loginRateLimiter;
    private final TransactionTemplate transactionTemplate;
    private final PasswordScreen passwordScreen;

    public PasswordService(UserRepository userRepository, PasswordEncoder passwordEncoder, JwtService jwtService,
            AuditService auditService, LoginRateLimiter loginRateLimiter, TransactionTemplate transactionTemplate,
            PasswordScreen passwordScreen) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.auditService = auditService;
        this.loginRateLimiter = loginRateLimiter;
        this.transactionTemplate = transactionTemplate;
        this.passwordScreen = passwordScreen;
    }

    /**
     * Changes the caller's own password after checking their current one, ends all their other
     * sessions, and returns a fresh access token so the caller stays signed in.
     *
     * <p>Wrong current passwords count against the same per-account limit as failed sign-ins, so a
     * stolen token cannot be used to guess the password faster than the sign-in form allows.</p>
     */
    public AuthResponse changeOwnPassword(JwtPrincipal actor, ChangePasswordRequest request) {
        User user = userRepository.findById(actor.userId())
                .orElseThrow(() -> new IllegalStateException("Authenticated user " + actor.userId() + " no longer exists"));
        String email = user.getEmail();
        loginRateLimiter.checkAllowed(ClientAddress.current(), email);

        String verifiedHash = user.getPasswordHash();
        boolean currentPasswordMatches = passwordEncoder.matches(request.currentPassword(), verifiedHash)
                && !PasswordPolicy.exceedsMaxBytes(request.currentPassword());
        if (!currentPasswordMatches) {
            loginRateLimiter.recordFailure(email);
            auditService.recordPasswordChangeFailed(user);
            throw new InvalidRequestException(WRONG_CURRENT_PASSWORD);
        }
        loginRateLimiter.recordSuccess(email);
        if (request.newPassword().equals(request.currentPassword())) {
            throw new InvalidRequestException(SAME_PASSWORD);
        }
        requireAcceptable(request.newPassword(), email);
        String newHash = passwordEncoder.encode(request.newPassword());

        User saved = transactionTemplate.execute(status -> {
            User locked = userRepository.lockById(actor.userId())
                    .filter(User::isEnabled)
                    .orElseThrow(() -> new IllegalStateException("Authenticated user " + actor.userId() + " is no longer available"));
            if (!locked.getPasswordHash().equals(verifiedHash)) {
                // Reset by an administrator (or changed in another request) after we checked it.
                throw new UserConflictException(CHANGED_MEANWHILE);
            }
            locked.changePassword(newHash);
            User updated = userRepository.saveAndFlush(locked);
            auditService.record(AuditAction.PASSWORD_CHANGED, updated.getId(), null, null);
            return updated;
        });

        return new AuthResponse(jwtService.generateAccessToken(saved), BEARER_TOKEN_TYPE,
                jwtService.accessTokenExpiresInSeconds(), UserResponse.from(saved));
    }

    /**
     * Sets a new password for another user and ends all their sessions; they sign in with it next.
     * Also clears the account's failed sign-in count, since a reset is often the answer to a lockout.
     * Administrators change their own password through {@link #changeOwnPassword}, which requires
     * the current one.
     */
    public void resetPassword(Long userId, ResetPasswordRequest request, JwtPrincipal actor) {
        if (actor.userId().equals(userId)) {
            throw new UserConflictException(USE_SELF_SERVICE);
        }
        User target = userRepository.findById(userId).orElseThrow(() -> new UserNotFoundException(userId));
        requireAcceptable(request.newPassword(), target.getEmail());
        String newHash = passwordEncoder.encode(request.newPassword());

        String email = transactionTemplate.execute(status -> {
            User user = userRepository.lockById(userId).orElseThrow(() -> new UserNotFoundException(userId));
            if (User.HISTORICAL_IMPORT_EMAIL.equals(user.getEmail())) {
                throw new UserConflictException(UserService.RESERVED_ACCOUNT);
            }
            user.changePassword(newHash);
            userRepository.saveAndFlush(user);
            auditService.record(AuditAction.PASSWORD_RESET, user.getId(), null, null);
            return user.getEmail();
        });
        loginRateLimiter.recordSuccess(email);
    }

    private void requireAcceptable(String newPassword, String email) {
        passwordScreen.problemWith(newPassword, email).ifPresent(problem -> {
            throw new InvalidRequestException(problem);
        });
    }
}
