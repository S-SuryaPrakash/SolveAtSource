package com.example.resolveX.exception;

/**
 * A client input error whose message is written for API consumers and is safe to return.
 *
 * <p>Plain {@link IllegalArgumentException}s may come from libraries or internal checks and
 * are answered with a generic message instead.</p>
 */
public class InvalidRequestException extends IllegalArgumentException {

    public InvalidRequestException(String message) {
        super(message);
    }
}
