package com.devsecops.lab1.model;

public record MeResponse(Long id, String username, String role, long expiresAt) {
}
