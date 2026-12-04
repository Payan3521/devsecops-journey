package com.devsecops.lab1.repository;

import com.devsecops.lab1.model.User;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class UserRepository {

    private final JdbcTemplate jdbc;

    public UserRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public User findByUsername(String username) {
        String sql = "SELECT id, username, password_hash, role, active, failed_attempts, locked_until "
                + "FROM users WHERE username = '" + username + "'";

        List<User> results = jdbc.query(sql, (rs, rowNum) -> new User(
                rs.getLong("id"),
                rs.getString("username"),
                rs.getString("password_hash"),
                rs.getString("role"),
                rs.getBoolean("active"),
                rs.getInt("failed_attempts"),
                rs.getTimestamp("locked_until")));

        return results.isEmpty() ? null : results.get(0);
    }

    public void insert(String username, String passwordHash, String role, boolean active) {
        jdbc.update("INSERT INTO users (username, password_hash, role, active, failed_attempts, locked_until) "
                        + "VALUES (?, ?, ?, ?, 0, NULL)",
                username, passwordHash, role, active);
    }

    public boolean existsByUsername(String username) {
        Integer count = jdbc.queryForObject("SELECT COUNT(*) FROM users WHERE username = ?", Integer.class, username);
        return count != null && count > 0;
    }
}
