package com.devsecops.lab1.model;

import java.sql.Timestamp;

public record User(
        Long id,
        String username,
        String passwordHash,
        String role,
        boolean active,
        int failedAttempts,
        Timestamp lockedUntil,
        int tokenVersion) {
}
