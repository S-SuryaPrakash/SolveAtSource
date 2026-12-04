package com.example.resolveX.dto;

import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;

/** An account incidents can be assigned to; deliberately omits email and account details. */
public record AssignableUserResponse(Long id, String name, UserRole role) {

    public static AssignableUserResponse from(User user) {
        return new AssignableUserResponse(user.getId(), user.getName(), user.getRole());
    }
}
