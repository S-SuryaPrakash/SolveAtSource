package com.example.resolveX.security;

import java.io.IOException;
import java.util.List;
import java.util.Locale;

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

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Authenticates requests carrying a valid ResolveX bearer access token.
 *
 * <p>The token proves identity only; the account's enabled state, email, and role are reloaded
 * from the database on every request.</p>
 */
@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final String BEARER_SCHEME = "Bearer";

    private final JwtService jwtService;
    private final UserRepository userRepository;
    private final AuthenticationEntryPoint authenticationEntryPoint;

    public JwtAuthenticationFilter(JwtService jwtService, UserRepository userRepository,
            AuthenticationEntryPoint authenticationEntryPoint) {
        this.jwtService = jwtService;
        this.userRepository = userRepository;
        this.authenticationEntryPoint = authenticationEntryPoint;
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
            reject(request, response, new BadCredentialsException("Missing bearer token"));
            return;
        }

        try {
            Claims claims = jwtService.parseAccessToken(parts[1].trim());
            JwtPrincipal principal = currentPrincipal(userIdFrom(claims));
            UsernamePasswordAuthenticationToken authentication =
                    new UsernamePasswordAuthenticationToken(
                            principal,
                            null,
                            List.of(new SimpleGrantedAuthority("ROLE_" + principal.role().name())));
            authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

            SecurityContext context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(authentication);
            SecurityContextHolder.setContext(context);
        } catch (JwtException | IllegalArgumentException exception) {
            reject(request, response, new BadCredentialsException("Invalid bearer token", exception));
            return;
        } catch (BadCredentialsException exception) {
            reject(request, response, exception);
            return;
        }

        filterChain.doFilter(request, response);
    }

    /**
     * Builds the principal from the current database state rather than the token claims, so that
     * disabling, deleting, or changing the role of an account takes effect on the very next request.
     */
    private JwtPrincipal currentPrincipal(long userId) {
        User user = userRepository.findById(userId)
                .filter(User::isEnabled)
                .orElseThrow(() -> new BadCredentialsException("Bearer token account is unavailable"));
        return new JwtPrincipal(user.getId(), user.getEmail(), user.getRole());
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

    private void reject(HttpServletRequest request, HttpServletResponse response,
            BadCredentialsException exception) throws IOException, ServletException {
        SecurityContextHolder.clearContext();
        authenticationEntryPoint.commence(request, response, exception);
    }
}
