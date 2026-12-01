package com.example.resolveX.security;

import java.security.Principal;

import com.example.resolveX.entity.UserRole;

/** Authenticated identity established from a validated access token. */
public record JwtPrincipal(Long userId, String email, UserRole role) implements Principal {

    @Override
    public String getName() {
        return email;
    }
}
