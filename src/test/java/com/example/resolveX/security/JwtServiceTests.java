package com.example.resolveX.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;

import javax.crypto.SecretKey;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import com.example.resolveX.config.JwtProperties;
import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.IncorrectClaimException;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MissingClaimException;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;

/**
 * Direct tests of token issuing and verification. Other tests either mock this service or only send
 * valid tokens, which would not notice a verification check that silently stopped rejecting.
 */
class JwtServiceTests {

    /** 32 bytes, the minimum for HS256. */
    private static final String SECRET = Base64.getEncoder()
            .encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII));
    private static final String ISSUER = "resolvex-unit-test";
    private static final long EXPIRATION_MINUTES = 30;

    private final JwtService jwtService = service(SECRET, ISSUER, EXPIRATION_MINUTES);
    private final SecretKey key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(SECRET));

    // --- Issuing ---

    @Test
    void issuedTokenCarriesIdentityIssuerAndConfiguredLifetime() {
        Claims claims = jwtService.parseAccessToken(jwtService.generateAccessToken(user(42L, UserRole.AGENT)));

        assertEquals(ISSUER, claims.getIssuer());
        assertEquals("42", claims.getSubject());
        assertEquals("agent@example.com", claims.get(JwtService.EMAIL_CLAIM, String.class));
        assertEquals("AGENT", claims.get(JwtService.ROLE_CLAIM, String.class));
        assertEquals(0, ((Number) claims.get(JwtService.SESSION_VERSION_CLAIM)).longValue(),
                "tokens carry the account's session version so a password change can end them");
        assertEquals(Duration.ofMinutes(EXPIRATION_MINUTES),
                Duration.between(claims.getIssuedAt().toInstant(), claims.getExpiration().toInstant()));
        assertEquals(EXPIRATION_MINUTES * 60, jwtService.accessTokenExpiresInSeconds());
    }

    @Test
    void everyTokenHasAUniqueId() {
        User user = user(42L, UserRole.AGENT);

        String first = jwtService.parseAccessToken(jwtService.generateAccessToken(user)).getId();
        String second = jwtService.parseAccessToken(jwtService.generateAccessToken(user)).getId();

        assertNotNull(first);
        assertNotEquals(first, second);
    }

    @Test
    void tokenIsNotIssuedForAnUnsavedUser() {
        User unsaved = new User("Unsaved", "unsaved@example.com", "hash", UserRole.AGENT);

        assertThrows(IllegalArgumentException.class, () -> jwtService.generateAccessToken(unsaved));
        assertThrows(IllegalArgumentException.class, () -> jwtService.generateAccessToken(null));
    }

    // --- Verification ---

    @Test
    void tokenEditedAfterSigningIsRejected() {
        String token = jwtService.generateAccessToken(user(42L, UserRole.AGENT));
        String[] parts = token.split("\\.");
        String payload = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
        String escalated = payload.replace("\"AGENT\"", "\"ADMIN\"");
        assertNotEquals(payload, escalated);
        String tampered = parts[0] + "." + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(escalated.getBytes(StandardCharsets.UTF_8)) + "." + parts[2];

        assertThrows(SignatureException.class, () -> jwtService.parseAccessToken(tampered));
    }

    @Test
    void tokenSignedWithAnotherKeyIsRejected() {
        String forged = validClaims().signWith(Jwts.SIG.HS256.key().build(), Jwts.SIG.HS256).compact();

        assertThrows(SignatureException.class, () -> jwtService.parseAccessToken(forged));
    }

    @Test
    void unsignedTokenIsRejected() {
        String unsigned = validClaims().compact();
        assertTrue(unsigned.endsWith("."), "expected an alg=none token");

        assertThrows(JwtException.class, () -> jwtService.parseAccessToken(unsigned));
    }

    @Test
    void tokenSignedWithAnAsymmetricAlgorithmIsRejected() {
        KeyPair pair = Jwts.SIG.RS256.keyPair().build();
        String rsaSigned = validClaims().signWith(pair.getPrivate(), Jwts.SIG.RS256).compact();

        assertThrows(JwtException.class, () -> jwtService.parseAccessToken(rsaSigned));
    }

    @Test
    void tokenFromAnotherIssuerIsRejected() {
        String foreign = validClaims().issuer("another-environment").signWith(key, Jwts.SIG.HS256).compact();

        IncorrectClaimException exception =
                assertThrows(IncorrectClaimException.class, () -> jwtService.parseAccessToken(foreign));
        assertEquals(Claims.ISSUER, exception.getClaimName());
    }

    @Test
    void tokenWithoutIssuerIsRejected() {
        String noIssuer = validClaims().issuer(null).signWith(key, Jwts.SIG.HS256).compact();

        assertThrows(MissingClaimException.class, () -> jwtService.parseAccessToken(noIssuer));
    }

    @Test
    void tokenIsRejectedOnceExpiredWithNoGracePeriod() {
        Instant now = Instant.now();
        String expired = validClaims()
                .issuedAt(Date.from(now.minusSeconds(1800)))
                .expiration(Date.from(now.minusSeconds(1)))
                .signWith(key, Jwts.SIG.HS256)
                .compact();

        assertThrows(ExpiredJwtException.class, () -> jwtService.parseAccessToken(expired));
    }

    @Test
    void garbageIsRejected() {
        assertThrows(JwtException.class, () -> jwtService.parseAccessToken("not.a.token"));
        assertThrows(IllegalArgumentException.class, () -> jwtService.parseAccessToken(""));
    }

    // --- Configuration: the bean cannot be created, so the app refuses to start, with weak or missing settings ---

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   ", "not base64 !!!"})
    void missingOrUnreadableSecretPreventsStartup(String secret) {
        IllegalStateException exception = assertThrows(IllegalStateException.class,
                () -> service(secret, ISSUER, EXPIRATION_MINUTES));
        assertTrue(exception.getMessage().startsWith("JWT_SECRET must"));
    }

    @Test
    void secretShorterThan32BytesPreventsStartup() {
        String short31 = Base64.getEncoder().encodeToString(new byte[31]);

        IllegalStateException exception = assertThrows(IllegalStateException.class,
                () -> service(short31, ISSUER, EXPIRATION_MINUTES));
        assertTrue(exception.getMessage().contains("32 bytes"));
        service(SECRET, ISSUER, EXPIRATION_MINUTES);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = "  ")
    void missingIssuerPreventsStartup(String issuer) {
        assertThrows(IllegalStateException.class, () -> service(SECRET, issuer, EXPIRATION_MINUTES));
    }

    @ParameterizedTest
    @ValueSource(longs = {0, -5})
    void nonPositiveExpirationPreventsStartup(long minutes) {
        assertThrows(IllegalStateException.class, () -> service(SECRET, ISSUER, minutes));
    }

    @Test
    void settingsNeverPrintTheSecret() {
        JwtProperties properties = new JwtProperties(SECRET, ISSUER, EXPIRATION_MINUTES);

        assertFalse(properties.toString().contains(SECRET));
        assertTrue(properties.toString().contains("secret=<redacted>"));
        assertTrue(properties.toString().contains(ISSUER));
        assertTrue(new JwtProperties(null, ISSUER, EXPIRATION_MINUTES).toString().contains("secret=<not set>"));
    }

    private static JwtService service(String secret, String issuer, long expirationMinutes) {
        return new JwtService(new JwtProperties(secret, issuer, expirationMinutes));
    }

    /** Claims identical to a real token's, for building tokens the service did not issue. */
    private static JwtBuilder validClaims() {
        Instant now = Instant.now();
        return Jwts.builder()
                .issuer(ISSUER)
                .subject("42")
                .claim(JwtService.EMAIL_CLAIM, "agent@example.com")
                .claim(JwtService.ROLE_CLAIM, "AGENT")
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(600)));
    }

    private static User user(long id, UserRole role) {
        User user = mock(User.class);
        when(user.getId()).thenReturn(id);
        when(user.getEmail()).thenReturn(role.name().toLowerCase() + "@example.com");
        when(user.getRole()).thenReturn(role);
        return user;
    }
}
