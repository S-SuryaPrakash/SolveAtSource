package com.example.resolveX.dto;

import java.time.LocalDateTime;

import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;

/** Safe user representation for API responses; it deliberately excludes passwordHash. */
public record UserResponse(
        Long id,
        String name,
        String email,
        UserRole role,
        boolean enabled,
        LocalDateTime createdAt,
        LocalDateTime updatedAt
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
