package com.example.resolveX.service;

import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.example.resolveX.dto.AuthResponse;
import com.example.resolveX.dto.LoginRequest;
import com.example.resolveX.dto.UserResponse;
import com.example.resolveX.entity.User;
import com.example.resolveX.exception.InvalidCredentialsException;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.security.ClientAddress;
import com.example.resolveX.security.JwtService;
import com.example.resolveX.security.LoginRateLimiter;
import com.example.resolveX.security.PasswordPolicy;

/** Authenticates local users and creates short-lived access tokens. */
@Service
public class AuthenticationService {

    private static final String BEARER_TOKEN_TYPE = "Bearer";

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuditService auditService;
    private final LoginRateLimiter loginRateLimiter;

    /**
     * Hash of a random value that no one knows. Unknown emails are checked against it so that every
     * failed login performs the same slow hash comparison and response timing does not reveal
     * which emails have accounts.
     */
    private final String unknownUserPasswordHash;

    public AuthenticationService(UserRepository userRepository, PasswordEncoder passwordEncoder,
            JwtService jwtService, AuditService auditService, LoginRateLimiter loginRateLimiter) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.auditService = auditService;
        this.loginRateLimiter = loginRateLimiter;
        this.unknownUserPasswordHash = passwordEncoder.encode(UUID.randomUUID().toString());
    }

    /**
     * Deliberately not {@code @Transactional}: a surrounding transaction would hold a pooled database
     * connection through the slow password hash and then wait for a second one to write the audit
     * event, so a burst of concurrent logins could exhaust the pool and stall every endpoint. The
     * account lookup and the audit write each use their own short transaction instead.
     */
    public AuthResponse login(LoginRequest request) {
        String email = request.email().trim().toLowerCase(Locale.ROOT);
        String password = request.password();
        // Before any database work or hashing, so throttled requests are cheap to reject.
        loginRateLimiter.checkAllowed(ClientAddress.current(), email);
        Optional<User> account = userRepository.findByEmail(email);

        // Always run the hash comparison, even when the outcome is already known, to keep timing uniform.
        boolean passwordMatches = passwordEncoder.matches(
                password,
                account.map(User::getPasswordHash).orElse(unknownUserPasswordHash));

        User user = account.orElse(null);
        AuditService.LoginFailureReason failure = user == null ? AuditService.LoginFailureReason.UNKNOWN_EMAIL
                : !user.isEnabled() ? AuditService.LoginFailureReason.ACCOUNT_DISABLED
                : !passwordMatches || PasswordPolicy.exceedsMaxBytes(password) ? AuditService.LoginFailureReason.INVALID_PASSWORD
                : null;
        if (failure != null) {
            // The caller always gets the same generic error; only the audit log records why.
            loginRateLimiter.recordFailure(email);
            auditService.recordLoginFailed(email, user, failure);
            throw new InvalidCredentialsException();
        }
        loginRateLimiter.recordSuccess(email);
        auditService.recordLoginSucceeded(user);

        return new AuthResponse(
                jwtService.generateAccessToken(user),
                BEARER_TOKEN_TYPE,
                jwtService.accessTokenExpiresInSeconds(),
                UserResponse.from(user));
    }
}
