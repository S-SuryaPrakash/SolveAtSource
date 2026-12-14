package com.example.resolveX.dto;

import java.time.Instant;

import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;

import io.swagger.v3.oas.annotations.media.Schema;

/** Safe user representation for API responses; it deliberately excludes passwordHash. */
public record UserResponse(
        Long id,
        String name,
        String email,
        UserRole role,
        boolean enabled,
        @Schema(description = "When the account was created, in UTC", example = "2026-12-04T18:14:53.694324Z")
        Instant createdAt,
        @Schema(description = "When the account was last changed, in UTC", example = "2026-12-04T18:14:53.694324Z")
        Instant updatedAt
) {

    public static UserResponse from(User user) {
        return new UserResponse(
                user.getId(),
                user.getName(),
                user.getEmail(),
                user.getRole(),
                user.isEnabled(),
                user.getCreatedAt(),
                user.getUpdatedAt());
    }
}
