package com.devsecops.lab4.web;

/**
 * Una peticion supero el tiempo maximo de procesamiento. HTTP 504.
 */
public final class RequestTimeoutException extends Exception {

    public RequestTimeoutException(String message) {
        super(message);
    }
}
