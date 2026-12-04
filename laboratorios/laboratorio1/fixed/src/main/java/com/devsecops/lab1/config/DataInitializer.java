package com.devsecops.lab1.config;

import com.devsecops.lab1.repository.UserRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class DataInitializer {

    @Bean
    CommandLineRunner seedUsers(UserRepository users, PasswordEncoder passwordEncoder) {
        return args -> {
            String hash = passwordEncoder.encode("Password123!");
            insertIfMissing(users, "ana", hash, "ADMIN", true);
            insertIfMissing(users, "bruno", hash, "USER", true);
            insertIfMissing(users, "carla", hash, "USER", false);
        };
    }

    private void insertIfMissing(UserRepository users, String username, String hash, String role, boolean active) {
        if (!users.existsByUsername(username)) {
            users.insert(username, hash, role, active);
        }
    }
}
