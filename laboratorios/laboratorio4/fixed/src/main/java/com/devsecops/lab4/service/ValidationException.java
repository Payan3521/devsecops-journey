package com.devsecops.lab4.service;

/**
 * Error de validacion de entrada. El servidor lo traduce a HTTP 400.
 */
public final class ValidationException extends RuntimeException {

    public ValidationException(String message) {
        super(message);
    }
}
