package com.example.resolveX.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** External JWT settings supplied by the deployment environment. */
@ConfigurationProperties(prefix = "app.jwt")
public record JwtProperties(
        String secret,
        String issuer,
        long expirationMinutes
) {

    /**
     * Masks the secret. A record's generated {@code toString()} prints every component, so logging or
     * reporting this object would otherwise disclose the signing secret.
     */
    @Override
    public String toString() {
        return "JwtProperties[secret=" + (secret == null || secret.isBlank() ? "<not set>" : "<redacted>")
                + ", issuer=" + issuer + ", expirationMinutes=" + expirationMinutes + "]";
    }
}
