package com.example.resolveX.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.Date;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import com.example.resolveX.entity.UserRole;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;

@ExtendWith(MockitoExtension.class)
class JwtAuthenticationFilterTests {

    @Mock
    private JwtService jwtService;

    @Mock
    private AuthenticationEntryPoint authenticationEntryPoint;

    @AfterEach
    void clearSecurityContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void missingAuthorizationHeaderContinuesAnonymously() throws Exception {
        JwtAuthenticationFilter filter = new JwtAuthenticationFilter(jwtService, authenticationEntryPoint);
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertSame(request, chain.getRequest());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verifyNoInteractions(jwtService, authenticationEntryPoint);
    }

    @Test
    void validBearerTokenEstablishesAuthenticatedPrincipalAndRole() throws Exception {
        JwtAuthenticationFilter filter = new JwtAuthenticationFilter(jwtService, authenticationEntryPoint);
        Claims claims = validClaims();
        when(jwtService.parseAccessToken("signed-token")).thenReturn(claims);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Bearer signed-token");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        assertSame(request, chain.getRequest());
        assertTrue(authentication.isAuthenticated());
        JwtPrincipal principal = assertInstanceOf(JwtPrincipal.class, authentication.getPrincipal());
        assertEquals(42L, principal.userId());
        assertEquals("admin@example.com", principal.email());
        assertEquals(UserRole.ADMIN, principal.role());
        assertEquals("admin@example.com", authentication.getName());
        assertEquals("ROLE_ADMIN", authentication.getAuthorities().iterator().next().getAuthority());
        assertInstanceOf(WebAuthenticationDetails.class, authentication.getDetails());
        verify(jwtService).parseAccessToken("signed-token");
    }

    @Test
    void invalidBearerTokenReturnsGenericProblemResponse() throws Exception {
        JwtAuthenticationFilter filter = new JwtAuthenticationFilter(
                jwtService,
                new RestAuthenticationEntryPoint());
        when(jwtService.parseAccessToken("not-a-token")).thenThrow(new MalformedJwtException("invalid"));
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Bearer not-a-token");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertEquals(401, response.getStatus());
        assertTrue(response.getContentType().startsWith(MediaType.APPLICATION_PROBLEM_JSON_VALUE));
        assertEquals("Bearer", response.getHeader("WWW-Authenticate"));
        assertTrue(response.getContentAsString().contains("Authentication is required or the bearer token is invalid"));
        assertFalse(response.getContentAsString().contains("not-a-token"));
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    void bearerTokenWithMissingRequiredClaimIsRejected() throws Exception {
        JwtAuthenticationFilter filter = new JwtAuthenticationFilter(jwtService, authenticationEntryPoint);
        Claims claimsWithoutExpiration = Jwts.claims()
                .subject("42")
                .add(JwtService.EMAIL_CLAIM, "admin@example.com")
                .add(JwtService.ROLE_CLAIM, "ADMIN")
                .build();
        when(jwtService.parseAccessToken("signed-token")).thenReturn(claimsWithoutExpiration);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Bearer signed-token");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        verify(authenticationEntryPoint).commence(
                org.mockito.ArgumentMatchers.same(request),
                org.mockito.ArgumentMatchers.same(response),
                org.mockito.ArgumentMatchers.any());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    private Claims validClaims() {
        return Jwts.claims()
                .subject("42")
                .expiration(Date.from(Instant.now().plusSeconds(60)))
                .add(JwtService.EMAIL_CLAIM, "admin@example.com")
                .add(JwtService.ROLE_CLAIM, "ADMIN")
                .build();
    }
}
