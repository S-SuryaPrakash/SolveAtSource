package com.example.resolveX.security;

import java.time.Instant;
import java.util.Date;
import java.util.UUID;

import javax.crypto.SecretKey;

import org.springframework.stereotype.Service;

import com.example.resolveX.config.JwtProperties;
import com.example.resolveX.entity.User;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.DecodingException;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;

/**
 * Issues and verifies ResolveX access tokens.
 *
 * <p>The settings are validated and the signing key and parser are built once, when the bean is
 * created: invalid configuration stops startup, and the raw secret is not read again afterwards. The
 * key stays private to this class, so nothing else in the application can mint tokens.</p>
 */
@Service
public class JwtService {

    public static final String EMAIL_CLAIM = "email";
    public static final String ROLE_CLAIM = "role";
    /** The account's session version when the token was issued; see {@link User#getSessionVersion()}. */
    public static final String SESSION_VERSION_CLAIM = "sv";

    private static final int MIN_SECRET_BYTES = 32;

    private final SecretKey signingKey;
    private final String issuer;
    private final long expiresInSeconds;
    private final JwtParser parser;

    public JwtService(JwtProperties properties) {
        this.signingKey = signingKey(properties.secret());
        this.issuer = requiredIssuer(properties.issuer());
        this.expiresInSeconds = expiresInSeconds(properties.expirationMinutes());
        // Immutable and thread-safe, so one instance serves every request.
        this.parser = Jwts.parser()
                .verifyWith(signingKey)
                .requireIssuer(issuer)
                .build();
    }

    public String generateAccessToken(User user) {
        if (user == null || user.getId() == null) {
            throw new IllegalArgumentException("A persisted user is required to generate an access token");
        }

        Instant issuedAt = Instant.now();
        Instant expiresAt = issuedAt.plusSeconds(expiresInSeconds);
        return Jwts.builder()
                .issuer(issuer)
                .subject(user.getId().toString())
                .claim(EMAIL_CLAIM, user.getEmail())
                .claim(ROLE_CLAIM, user.getRole().name())
                .claim(SESSION_VERSION_CLAIM, user.getSessionVersion())
                .issuedAt(Date.from(issuedAt))
                .expiration(Date.from(expiresAt))
                .id(UUID.randomUUID().toString())
                .signWith(signingKey, Jwts.SIG.HS256)
                .compact();
    }

    public Claims parseAccessToken(String token) {
        return parser.parseSignedClaims(token).getPayload();
    }

    public long accessTokenExpiresInSeconds() {
        return expiresInSeconds;
    }

    private static SecretKey signingKey(String secret) {
        if (secret == null || secret.isBlank()) {
            throw new IllegalStateException("JWT_SECRET must be configured");
        }

        byte[] keyBytes;
        try {
            keyBytes = Decoders.BASE64.decode(secret);
        } catch (DecodingException | IllegalArgumentException exception) {
            throw new IllegalStateException("JWT_SECRET must be Base64 encoded", exception);
        }
        if (keyBytes.length < MIN_SECRET_BYTES) {
            throw new IllegalStateException("JWT_SECRET must contain at least " + MIN_SECRET_BYTES + " bytes");
        }
        return Keys.hmacShaKeyFor(keyBytes);
    }

    private static String requiredIssuer(String issuer) {
        if (issuer == null || issuer.isBlank()) {
            throw new IllegalStateException("JWT issuer must be configured");
        }
        return issuer;
    }

    private static long expiresInSeconds(long expirationMinutes) {
        if (expirationMinutes <= 0) {
            throw new IllegalStateException("JWT expiration must be greater than zero");
        }
        return Math.multiplyExact(expirationMinutes, 60L);
    }
}
