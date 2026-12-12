package com.example.resolveX.security;

import org.springframework.http.HttpMethod;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * The routes anyone may call without signing in. Defined once and used by both the authorization
 * rules (which permit them) and {@link JwtAuthenticationFilter} (which ignores bearer tokens on them),
 * so the two cannot drift apart.
 *
 * <p>Ignoring tokens here means a client that still sends an expired or otherwise invalid token can
 * sign in again, rather than being locked out with a 401 until it drops the header.</p>
 */
public final class PublicEndpoints {

    private static final PathPatternRequestMatcher.Builder PATHS = PathPatternRequestMatcher.withDefaults();

    public static final RequestMatcher MATCHER = new OrRequestMatcher(
            PATHS.matcher(HttpMethod.POST, "/auth/login"),
            PATHS.matcher(HttpMethod.GET, "/health"),
            PATHS.matcher("/v3/api-docs/**"),
            PATHS.matcher("/swagger-ui/**"),
            PATHS.matcher("/swagger-ui.html"),
            PATHS.matcher("/error"));

    private PublicEndpoints() {
    }
}
