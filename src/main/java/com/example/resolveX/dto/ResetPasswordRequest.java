package com.example.resolveX.dto;

import com.example.resolveX.security.PasswordPolicy;
import com.example.resolveX.validation.MaxUtf8Bytes;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** An administrator's request to set a new password for another user. */
public record ResetPasswordRequest(
        @Schema(description = "At least 15 characters and at most 72 bytes", requiredMode = Schema.RequiredMode.REQUIRED)
        @NotBlank(message = "New password is required")
        @Size(min = PasswordPolicy.MIN_LENGTH, message = "New password must be at least 15 characters")
        @MaxUtf8Bytes(value = PasswordPolicy.MAX_BYTES, message = "New password must be at most 72 bytes")
        String newPassword
) {

    /** Never print passwords, for example in logs or debugger views. */
    @Override
    public String toString() {
        return "ResetPasswordRequest[newPassword=<redacted>]";
    }
}
