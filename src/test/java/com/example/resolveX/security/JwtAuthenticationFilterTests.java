package com.example.resolveX.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.Date;
import java.util.Optional;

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

import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;
import com.example.resolveX.repository.UserRepository;
import com.example.resolveX.security.RejectedRequestAuditor.TokenRejection;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.IncorrectClaimException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.security.SignatureException;

@ExtendWith(MockitoExtension.class)
class JwtAuthenticationFilterTests {

    @Mock
    private JwtService jwtService;

    @Mock
    private UserRepository userRepository;

    @Mock
    private AuthenticationEntryPoint authenticationEntryPoint;

    @Mock
    private RejectedRequestAuditor rejectedRequestAuditor;

    @AfterEach
    void clearSecurityContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void missingAuthorizationHeaderContinuesAnonymously() throws Exception {
        JwtAuthenticationFilter filter = filter(authenticationEntryPoint);
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertSame(request, chain.getRequest());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verifyNoInteractions(jwtService, userRepository, authenticationEntryPoint);
    }

    @Test
    void otherAuthorizationSchemeIsNotTreatedAsRejectedToken() throws Exception {
        JwtAuthenticationFilter filter = filter(authenticationEntryPoint);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Basic dXNlcjpwYXNz");
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), chain);

        assertSame(request, chain.getRequest());
        verifyNoInteractions(rejectedRequestAuditor, authenticationEntryPoint);
    }

    @Test
    void validBearerTokenEstablishesAuthenticatedPrincipalAndRole() throws Exception {
        JwtAuthenticationFilter filter = filter(authenticationEntryPoint);
        when(jwtService.parseAccessToken("signed-token")).thenReturn(validClaims());
        User user = user(42L, "admin@example.com", UserRole.ADMIN, true);
        when(userRepository.findById(42L)).thenReturn(Optional.of(user));
        MockHttpServletRequest request = bearerRequest();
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
    void currentDatabaseRoleOverridesStaleTokenRole() throws Exception {
        JwtAuthenticationFilter filter = filter(authenticationEntryPoint);
        when(jwtService.parseAccessToken("signed-token")).thenReturn(validClaims());
        User user = user(42L, "admin@example.com", UserRole.VIEWER, true);
        when(userRepository.findById(42L)).thenReturn(Optional.of(user));
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(bearerRequest(), new MockHttpServletResponse(), chain);

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        JwtPrincipal principal = assertInstanceOf(JwtPrincipal.class, authentication.getPrincipal());
        assertEquals(UserRole.VIEWER, principal.role());
        assertEquals("ROLE_VIEWER", authentication.getAuthorities().iterator().next().getAuthority());
    }

    @Test
    void tokenForDisabledAccountIsRejected() throws Exception {
        JwtAuthenticationFilter filter = filter(new RestAuthenticationEntryPoint());
        when(jwtService.parseAccessToken("signed-token")).thenReturn(validClaims());
        User user = user(42L, "admin@example.com", UserRole.ADMIN, false);
        when(userRepository.findById(42L)).thenReturn(Optional.of(user));
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        MockHttpServletRequest request = bearerRequest();
        filter.doFilter(request, response, chain);

        assertEquals(401, response.getStatus());
        assertNull(chain.getRequest());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verify(rejectedRequestAuditor).tokenRejected(same(request), same(TokenRejection.ACCOUNT_UNAVAILABLE), eq(42L));
    }

    @Test
    void tokenFromBeforeAPasswordChangeIsRejected() throws Exception {
        JwtAuthenticationFilter filter = filter(new RestAuthenticationEntryPoint());
        when(jwtService.parseAccessToken("signed-token")).thenReturn(validClaims());
        User user = mock(User.class);
        when(user.isEnabled()).thenReturn(true);
        when(user.getSessionVersion()).thenReturn(1L);
        when(userRepository.findById(42L)).thenReturn(Optional.of(user));
        MockHttpServletRequest request = bearerRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(401, response.getStatus());
        assertNull(chain.getRequest());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verify(rejectedRequestAuditor).tokenRejected(same(request), same(TokenRejection.SESSION_ENDED), eq(42L));
    }

    @Test
    void tokenWithoutASessionVersionIsRejected() throws Exception {
        JwtAuthenticationFilter filter = filter(new RestAuthenticationEntryPoint());
        Claims claims = Jwts.claims()
                .subject("42")
                .expiration(Date.from(Instant.now().plusSeconds(60)))
                .add(JwtService.EMAIL_CLAIM, "admin@example.com")
                .add(JwtService.ROLE_CLAIM, "ADMIN")
                .build();
        when(jwtService.parseAccessToken("signed-token")).thenReturn(claims);
        MockHttpServletRequest request = bearerRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertEquals(401, response.getStatus());
        verifyNoInteractions(userRepository);
        verify(rejectedRequestAuditor).tokenRejected(same(request), same(TokenRejection.INVALID_CLAIMS), isNull());
    }

    @Test
    void tokenForDeletedAccountIsRejected() throws Exception {
        JwtAuthenticationFilter filter = filter(authenticationEntryPoint);
        when(jwtService.parseAccessToken("signed-token")).thenReturn(validClaims());
        when(userRepository.findById(42L)).thenReturn(Optional.empty());
        MockHttpServletRequest request = bearerRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        verify(authenticationEntryPoint).commence(same(request), same(response), any());
        assertNull(chain.getRequest());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    void invalidBearerTokenReturnsGenericProblemResponse() throws Exception {
        JwtAuthenticationFilter filter = filter(new RestAuthenticationEntryPoint());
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
        verifyNoInteractions(userRepository);
        verify(rejectedRequestAuditor).tokenRejected(same(request), same(TokenRejection.MALFORMED), isNull());
    }

    @Test
    void rejectionReasonDistinguishesForgedExpiredAndForeignTokens() throws Exception {
        JwtAuthenticationFilter filter = filter(authenticationEntryPoint);
        Claims expiredClaims = Jwts.claims().subject("42").build();

        doThrow(new SignatureException("bad signature")).when(jwtService).parseAccessToken("signed-token");
        MockHttpServletRequest forged = bearerRequest();
        filter.doFilter(forged, new MockHttpServletResponse(), new MockFilterChain());

        doThrow(new ExpiredJwtException(null, expiredClaims, "expired")).when(jwtService).parseAccessToken("signed-token");
        MockHttpServletRequest expired = bearerRequest();
        filter.doFilter(expired, new MockHttpServletResponse(), new MockFilterChain());

        doThrow(new IncorrectClaimException(null, expiredClaims, Claims.ISSUER, "other", "wrong issuer"))
                .when(jwtService).parseAccessToken("signed-token");
        MockHttpServletRequest foreign = bearerRequest();
        filter.doFilter(foreign, new MockHttpServletResponse(), new MockFilterChain());

        verify(rejectedRequestAuditor).tokenRejected(same(forged), same(TokenRejection.BAD_SIGNATURE), isNull());
        verify(rejectedRequestAuditor).tokenRejected(same(expired), same(TokenRejection.EXPIRED), eq(42L));
        verify(rejectedRequestAuditor).tokenRejected(same(foreign), same(TokenRejection.WRONG_ISSUER), isNull());
        verifyNoMoreInteractions(rejectedRequestAuditor);
    }

    @Test
    void bearerSchemeWithoutTokenIsRecordedAsMissingToken() throws Exception {
        JwtAuthenticationFilter filter = filter(authenticationEntryPoint);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Bearer   ");

        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        verify(rejectedRequestAuditor).tokenRejected(same(request), same(TokenRejection.MISSING_TOKEN), isNull());
        verifyNoInteractions(jwtService);
    }

    @Test
    void bearerTokenWithMissingRequiredClaimIsRejected() throws Exception {
        JwtAuthenticationFilter filter = filter(authenticationEntryPoint);
        Claims claimsWithoutExpiration = Jwts.claims()
                .subject("42")
                .add(JwtService.EMAIL_CLAIM, "admin@example.com")
                .add(JwtService.ROLE_CLAIM, "ADMIN")
                .build();
        when(jwtService.parseAccessToken("signed-token")).thenReturn(claimsWithoutExpiration);
        MockHttpServletRequest request = bearerRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        verify(authenticationEntryPoint).commence(same(request), same(response), any());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verifyNoInteractions(userRepository);
    }

    private JwtAuthenticationFilter filter(AuthenticationEntryPoint entryPoint) {
        return new JwtAuthenticationFilter(jwtService, userRepository, entryPoint, rejectedRequestAuditor);
    }

    private MockHttpServletRequest bearerRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Bearer signed-token");
        return request;
    }

    private User user(long id, String email, UserRole role, boolean enabled) {
        User user = mock(User.class);
        when(user.isEnabled()).thenReturn(enabled);
        if (enabled) {
            when(user.getId()).thenReturn(id);
            when(user.getEmail()).thenReturn(email);
            when(user.getRole()).thenReturn(role);
        }
        return user;
    }

    private Claims validClaims() {
        return Jwts.claims()
                .subject("42")
                .expiration(Date.from(Instant.now().plusSeconds(60)))
                .add(JwtService.EMAIL_CLAIM, "admin@example.com")
                .add(JwtService.ROLE_CLAIM, "ADMIN")
                .add(JwtService.SESSION_VERSION_CLAIM, 0)
                .build();
    }
}
