package com.example.resolveX.exception;

/** A user-management request conflicts with existing data or an account-safety rule (HTTP 409). */
public class UserConflictException extends RuntimeException {

    public UserConflictException(String message) {
        super(message);
    }
}
