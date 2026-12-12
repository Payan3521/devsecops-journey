package com.devsecops.lab4.service;

/**
 * El cuerpo o la longitud declarada superan el maximo permitido. HTTP 413.
 */
public final class PayloadTooLargeException extends RuntimeException {

    public PayloadTooLargeException(String message) {
        super(message);
    }
}
