package com.example.resolveX.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import com.example.resolveX.dto.AuthResponse;
import com.example.resolveX.dto.LoginRequest;
import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.exception.InvalidCredentialsException;
import com.example.resolveX.exception.LoginThrottledException;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.security.JwtService;
import com.example.resolveX.security.LoginRateLimiter;

@ExtendWith(MockitoExtension.class)
class AuthenticationServiceTests {

    private static final String EMAIL = "agent@example.com";
    private static final String PASSWORD = "correct-horse-battery-staple";

    @Mock
    private UserRepository userRepository;

    @Mock
    private JwtService jwtService;

    @Mock
    private AuditService auditService;

    @Mock
    private LoginRateLimiter loginRateLimiter;

    private PasswordEncoder passwordEncoder;
    private AuthenticationService authenticationService;

    @BeforeEach
    void setUp() {
        // Low cost factor keeps the tests fast; the behaviour under test does not depend on it.
        passwordEncoder = spy(new BCryptPasswordEncoder(4));
        authenticationService = new AuthenticationService(userRepository, passwordEncoder, jwtService, auditService, loginRateLimiter);
    }

    @Test
    void validCredentialsReturnBearerToken() {
        User user = new User("Agent", EMAIL, passwordEncoder.encode(PASSWORD), UserRole.AGENT);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));
        when(jwtService.generateAccessToken(user)).thenReturn("signed-token");
        when(jwtService.accessTokenExpiresInSeconds()).thenReturn(1800L);

        AuthResponse response = authenticationService.login(new LoginRequest("  Agent@Example.COM ", PASSWORD));

        assertEquals("signed-token", response.accessToken());
        assertEquals("Bearer", response.tokenType());
        assertEquals(1800L, response.expiresInSeconds());
        assertEquals(EMAIL, response.user().email());
        verify(auditService).recordLoginSucceeded(user);
        verify(loginRateLimiter).recordSuccess(EMAIL);
    }

    @Test
    void wrongPasswordIsRejected() {
        User user = new User("Agent", EMAIL, passwordEncoder.encode(PASSWORD), UserRole.AGENT);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));

        assertThrows(InvalidCredentialsException.class,
                () -> authenticationService.login(new LoginRequest(EMAIL, "not-the-right-password")));
        verify(jwtService, never()).generateAccessToken(user);
        verify(auditService).recordLoginFailed(EMAIL, user, AuditService.LoginFailureReason.INVALID_PASSWORD);
        verify(loginRateLimiter).recordFailure(EMAIL);
    }

    @Test
    void throttledAttemptIsRejectedBeforeAnyLookupOrHashing() {
        doThrow(new LoginThrottledException(java.time.Duration.ofMinutes(5)))
                .when(loginRateLimiter).checkAllowed(any(), eq(EMAIL));

        assertThrows(LoginThrottledException.class,
                () -> authenticationService.login(new LoginRequest(EMAIL, PASSWORD)));
        verify(userRepository, never()).findByEmail(anyString());
        verify(passwordEncoder, never()).matches(any(), anyString());
        verify(loginRateLimiter, never()).recordFailure(anyString());
    }

    @Test
    void unknownEmailStillPerformsPasswordHashComparison() {
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.empty());

        assertThrows(InvalidCredentialsException.class,
                () -> authenticationService.login(new LoginRequest(EMAIL, PASSWORD)));
        verify(passwordEncoder).matches(eq(PASSWORD), anyString());
        verify(auditService).recordLoginFailed(eq(EMAIL), isNull(), eq(AuditService.LoginFailureReason.UNKNOWN_EMAIL));
    }

    @Test
    void disabledAccountIsRejectedAfterPasswordHashComparison() {
        String hash = passwordEncoder.encode(PASSWORD);
        User user = new User("Agent", EMAIL, hash, UserRole.AGENT);
        user.setEnabled(false);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));

        assertThrows(InvalidCredentialsException.class,
                () -> authenticationService.login(new LoginRequest(EMAIL, PASSWORD)));
        verify(passwordEncoder).matches(eq(PASSWORD), same(hash));
        verify(auditService).recordLoginFailed(EMAIL, user, AuditService.LoginFailureReason.ACCOUNT_DISABLED);
    }

    @Test
    void passwordLongerThanBcryptLimitIsRejectedEvenWhenItsPrefixMatches() {
        String seventyTwoBytes = "p".repeat(72);
        User user = new User("Agent", EMAIL, passwordEncoder.encode(seventyTwoBytes), UserRole.AGENT);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));

        assertThrows(InvalidCredentialsException.class,
                () -> authenticationService.login(new LoginRequest(EMAIL, seventyTwoBytes + "extra")));
        verify(auditService).recordLoginFailed(EMAIL, user, AuditService.LoginFailureReason.INVALID_PASSWORD);
    }
}
