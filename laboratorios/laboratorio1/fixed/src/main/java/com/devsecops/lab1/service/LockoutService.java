package com.devsecops.lab1.service;

import java.sql.Timestamp;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class LockoutService {

    private final JdbcTemplate jdbc;
    private final int maxAttempts;
    private final int lockMinutes;

    public LockoutService(JdbcTemplate jdbc,
                          @Value("${app.lockout.max-attempts:5}") int maxAttempts,
                          @Value("${app.lockout.lock-minutes:5}") int lockMinutes) {
        this.jdbc = jdbc;
        this.maxAttempts = maxAttempts;
        this.lockMinutes = lockMinutes;
    }

    public boolean isLocked(String username) {
        Timestamp lockedUntil = jdbc.query(
                "SELECT locked_until FROM users WHERE username = ?",
                rs -> rs.next() ? rs.getTimestamp(1) : null,
                username);
        return lockedUntil != null && lockedUntil.after(new Timestamp(System.currentTimeMillis()));
    }

    public void registerFailure(String username) {
        jdbc.update("UPDATE users SET failed_attempts = failed_attempts + 1 WHERE username = ?", username);

        Timestamp until = new Timestamp(System.currentTimeMillis() + lockMinutes * 60_000L);
        jdbc.update("UPDATE users SET locked_until = ? WHERE username = ? AND failed_attempts >= ?",
                until, username, maxAttempts);
    }

    public void resetFailures(String username) {
        jdbc.update("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = ?", username);
    }
}
