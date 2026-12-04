package com.devsecops.lab1.model;

public record TokenClaims(Long userId, String username, String role, long expiresAt, int tokenVersion) {
}
