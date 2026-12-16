package com.example.resolveX.security;

import java.io.IOException;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.security.RejectedRequestAuditor.TokenRejection;

import io.jsonwebtoken.ClaimJwtException;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.IncorrectClaimException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.MissingClaimException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Authenticates requests carrying a valid ResolveX bearer access token.
 *
 * <p>The token proves identity only; the account's enabled state, email, and role are reloaded
 * from the database on every request.</p>
 *
 * <p>A presented token that is rejected is recorded, with the reason, through
 * {@link RejectedRequestAuditor}. Requests without an {@code Authorization} header are not.</p>
 *
 * <p>Tokens are not processed at all on {@link PublicEndpoints}: those routes need no identity, and
 * rejecting a stale token there would stop a client from signing in again.</p>
 */
@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final String BEARER_SCHEME = "Bearer";

    private final JwtService jwtService;
    private final UserRepository userRepository;
    private final AuthenticationEntryPoint authenticationEntryPoint;
    private final RejectedRequestAuditor rejectedRequestAuditor;

    public JwtAuthenticationFilter(JwtService jwtService, UserRepository userRepository,
            AuthenticationEntryPoint authenticationEntryPoint, RejectedRequestAuditor rejectedRequestAuditor) {
        this.jwtService = jwtService;
        this.userRepository = userRepository;
        this.authenticationEntryPoint = authenticationEntryPoint;
        this.rejectedRequestAuditor = rejectedRequestAuditor;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return PublicEndpoints.MATCHER.matches(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String authorization = request.getHeader("Authorization");
        if (authorization == null) {
            filterChain.doFilter(request, response);
            return;
        }

        String[] parts = authorization.trim().split("\\s+", 2);
        if (parts.length == 0 || !BEARER_SCHEME.equalsIgnoreCase(parts[0])) {
            filterChain.doFilter(request, response);
            return;
        }
        if (parts.length != 2 || parts[1].isBlank()) {
            reject(request, response, TokenRejection.MISSING_TOKEN, null);
            return;
        }

        Claims claims;
        try {
            claims = jwtService.parseAccessToken(parts[1].trim());
        } catch (ExpiredJwtException exception) {
            // The signature was verified before expiry was checked, so the subject can be trusted.
            reject(request, response, TokenRejection.EXPIRED, subjectOf(exception.getClaims()));
            return;
        } catch (JwtException | IllegalArgumentException exception) {
            reject(request, response, classify(exception), null);
            return;
        }

        long userId;
        long sessionVersion;
        try {
            userId = userIdFrom(claims);
            sessionVersion = sessionVersionFrom(claims);
        } catch (JwtException | IllegalArgumentException exception) {
            reject(request, response, TokenRejection.INVALID_CLAIMS, null);
            return;
        }

        Optional<User> account = userRepository.findById(userId).filter(User::isEnabled);
        if (account.isEmpty()) {
            reject(request, response, TokenRejection.ACCOUNT_UNAVAILABLE, userId);
            return;
        }
        if (account.get().getSessionVersion() != sessionVersion) {
            // Issued before the password was last changed or reset.
            reject(request, response, TokenRejection.SESSION_ENDED, userId);
            return;
        }

        JwtPrincipal principal = principalOf(account.get());
        UsernamePasswordAuthenticationToken authentication =
                new UsernamePasswordAuthenticationToken(
                        principal,
                        null,
                        List.of(new SimpleGrantedAuthority("ROLE_" + principal.role().name())));
        authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);

        filterChain.doFilter(request, response);
    }

    /**
     * Builds the principal from the current database state rather than the token claims, so that
     * disabling, deleting, or changing the role of an account takes effect on the very next request.
     */
    private static JwtPrincipal principalOf(User user) {
        return new JwtPrincipal(user.getId(), user.getEmail(), user.getRole());
    }

    /** The session version the token was issued for; tokens without one are rejected. */
    private static long sessionVersionFrom(Claims claims) {
        Object value = claims.get(JwtService.SESSION_VERSION_CLAIM);
        if (!(value instanceof Integer || value instanceof Long)) {
            throw new IllegalArgumentException("Access token session version is missing");
        }
        return ((Number) value).longValue();
    }

    /** Validates the required token claims and returns the user ID from the subject. */
    private long userIdFrom(Claims claims) {
        String subject = claims.getSubject();
        String email = claims.get(JwtService.EMAIL_CLAIM, String.class);
        String roleClaim = claims.get(JwtService.ROLE_CLAIM, String.class);
        if (subject == null || subject.isBlank()
                || email == null || email.isBlank()
                || roleClaim == null || roleClaim.isBlank()
                || claims.getExpiration() == null) {
            throw new IllegalArgumentException("Required access token claims are missing");
        }

        long userId = Long.parseLong(subject);
        if (userId <= 0) {
            throw new IllegalArgumentException("Invalid access token subject");
        }

        // The role claim must still be well formed, but the database role is authoritative.
        UserRole.valueOf(roleClaim.toUpperCase(Locale.ROOT));
        return userId;
    }

    /** Maps a parsing failure to a reason for the audit log; the caller always sees the same 401. */
    private static TokenRejection classify(RuntimeException exception) {
        if (exception instanceof io.jsonwebtoken.security.SecurityException) {
            return TokenRejection.BAD_SIGNATURE;
        }
        if (exception instanceof ClaimJwtException claimException) {
            return Claims.ISSUER.equals(claimName(claimException))
                    ? TokenRejection.WRONG_ISSUER
                    : TokenRejection.INVALID_CLAIMS;
        }
        return TokenRejection.MALFORMED;
    }

    private static String claimName(ClaimJwtException exception) {
        return exception instanceof IncorrectClaimException incorrect ? incorrect.getClaimName()
                : exception instanceof MissingClaimException missing ? missing.getClaimName()
                : null;
    }

    private static Long subjectOf(Claims claims) {
        try {
            return claims == null || claims.getSubject() == null ? null : Long.valueOf(claims.getSubject());
        } catch (NumberFormatException exception) {
            return null;
        }
    }

    private void reject(HttpServletRequest request, HttpServletResponse response, TokenRejection reason,
            Long subjectUserId) throws IOException, ServletException {
        SecurityContextHolder.clearContext();
        rejectedRequestAuditor.tokenRejected(request, reason, subjectUserId);
        authenticationEntryPoint.commence(request, response, new BadCredentialsException("Bearer token rejected"));
    }
}
