package com.example.resolveX.dto;

import com.example.resolveX.entity.User;

/** Minimal user reference embedded in other responses; omits email and account details. */
public record UserSummary(Long id, String name) {

    /** Returns {@code null} for a {@code null} user so optional references serialize as null. */
    public static UserSummary from(User user) {
        return user == null ? null : new UserSummary(user.getId(), user.getName());
    }
}
