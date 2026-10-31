package com.example.resolveX.exception;

/** Raised when submitted login credentials cannot authenticate an active user. */
public class InvalidCredentialsException extends RuntimeException {

    public InvalidCredentialsException() {
        super("Invalid email or password");
    }
}
