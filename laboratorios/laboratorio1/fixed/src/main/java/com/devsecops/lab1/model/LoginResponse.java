package com.devsecops.lab1.model;

public record LoginResponse(String token, long expiresIn, UserSummary user) {

    public record UserSummary(Long id, String username, String role) {
    }
}
