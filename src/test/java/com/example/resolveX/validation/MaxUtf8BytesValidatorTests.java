package com.example.resolveX.validation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.example.resolveX.dto.CreateUserRequest;
import com.example.resolveX.entity.UserRole;

import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;

class MaxUtf8BytesValidatorTests {

    private static ValidatorFactory factory;
    private static Validator validator;

    @BeforeAll
    static void createValidator() {
        factory = Validation.buildDefaultValidatorFactory();
        validator = factory.getValidator();
    }

    @AfterAll
    static void closeValidator() {
        factory.close();
    }

    @Test
    void passwordOfExactlySeventyTwoBytesIsAccepted() {
        assertTrue(validator.validate(request("p".repeat(72))).isEmpty());
    }

    @Test
    void multiByteCharactersAreCountedAsBytes() {
        // 37 characters, 74 bytes.
        var violations = validator.validate(request("é".repeat(37)));

        assertEquals(1, violations.size());
        assertEquals("Password must be at most 72 bytes", violations.iterator().next().getMessage());
    }

    private CreateUserRequest request(String password) {
        return new CreateUserRequest("User", "user@example.com", password, UserRole.VIEWER);
    }
}
