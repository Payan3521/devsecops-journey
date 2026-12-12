package com.devsecops.lab4.web;

import java.time.Duration;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Ejecuta el procesamiento de una peticion con un limite de tiempo y un pool
 * de hilos acotado. Evita que una operacion lenta consuma un worker para
 * siempre.
 */
public final class RequestGuard implements AutoCloseable {

    private final ExecutorService pool;
    private final int maxConcurrent;

    public RequestGuard(int threads) {
        if (threads <= 0) {
            throw new IllegalArgumentException("threads debe ser > 0");
        }
        this.maxConcurrent = threads;
        this.pool = Executors.newFixedThreadPool(threads, runnable -> {
            Thread thread = new Thread(runnable, "lab4-guard");
            thread.setDaemon(true);
            return thread;
        });
    }

    public <T> T call(Duration timeout, Callable<T> task) throws Exception {
        Future<T> future = pool.submit(task);
        try {
            return future.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException ex) {
            future.cancel(true);
            throw new RequestTimeoutException("Tiempo de espera agotado");
        } catch (InterruptedException ex) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            throw ex;
        } catch (ExecutionException ex) {
            Throwable cause = ex.getCause();
            if (cause instanceof Exception exception) {
                throw exception;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw ex;
        }
    }

    public int maxConcurrent() {
        return maxConcurrent;
    }

    @Override
    public void close() {
        pool.shutdownNow();
    }
}
