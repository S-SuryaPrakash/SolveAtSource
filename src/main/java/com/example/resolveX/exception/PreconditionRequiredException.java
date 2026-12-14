package com.example.resolveX.exception;

/** A write that must be conditional arrived without If-Match (428, RFC 6585). */
public class PreconditionRequiredException extends RuntimeException {

    public PreconditionRequiredException(String message) {
        super(message);
    }
}
