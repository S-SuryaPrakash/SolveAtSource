package com.example.resolveX.exception;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;
import org.springframework.http.ProblemDetail;

class GlobalExceptionHandlerTests {

    private final GlobalExceptionHandler handler = new GlobalExceptionHandler();

    @Test
    void clientFacingValidationMessageIsReturned() {
        ProblemDetail problem = handler.handleInvalidRequest(new InvalidRequestException("Page size must be greater than 0"));

        assertEquals(400, problem.getStatus());
        assertEquals("Page size must be greater than 0", problem.getDetail());
    }

    @Test
    void unexpectedIllegalArgumentMessageIsNotReturned() {
        ProblemDetail problem = handler.handleIllegalArgument(
                new IllegalArgumentException("A persisted user is required to generate an access token"));

        assertEquals(400, problem.getStatus());
        assertEquals("Invalid request", problem.getDetail());
    }
}
