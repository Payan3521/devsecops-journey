package com.devsecops.lab4;

import java.util.concurrent.CountDownLatch;

public final class Main {

    private Main() {
    }

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));
        Lab4Server server = Lab4Server.start(port);
        System.out.printf("Lab4 vulnerable escuchando en http://127.0.0.1:%d%n", server.port());
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                server.close();
            } catch (Exception ignored) {
                // apagado
            }
        }));
        new CountDownLatch(1).await();
    }
}
