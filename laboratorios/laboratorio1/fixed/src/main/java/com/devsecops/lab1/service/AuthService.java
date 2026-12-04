package com.devsecops.lab1.service;

import com.devsecops.lab1.model.LoginResponse;
import com.devsecops.lab1.model.LoginResponse.UserSummary;
import com.devsecops.lab1.model.MeResponse;
import com.devsecops.lab1.model.TokenClaims;
import com.devsecops.lab1.model.User;
import com.devsecops.lab1.repository.UserRepository;
import com.devsecops.lab1.security.TokenService;
import com.devsecops.lab1.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);

    private final UserRepository users;
    private final LockoutService lockout;
    private final PasswordEncoder passwordEncoder;
    private final TokenService tokens;
    private final String dummyHash;

    public AuthService(UserRepository users,
                       LockoutService lockout,
                       PasswordEncoder passwordEncoder,
                       TokenService tokens) {
        this.users = users;
        this.lockout = lockout;
        this.passwordEncoder = passwordEncoder;
        this.tokens = tokens;
        this.dummyHash = passwordEncoder.encode("dummy-password-not-used");
    }

    public LoginResponse login(String username, String password) {
        boolean locked;
        try {
            locked = lockout.isLocked(username);
        } catch (Exception e) {
            log.error("Fallo el servicio de bloqueo; se deniega el acceso (fail closed)", e);
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "Servicio no disponible");
        }

        if (locked) {
            throw invalidCredentials();
        }

        User user = users.findByUsername(username);
        if (user == null) {
            // Igualar el costo del hash para no filtrar la existencia por tiempo.
            passwordEncoder.matches(password, dummyHash);
            throw invalidCredentials();
        }

        boolean passwordMatches = passwordEncoder.matches(password, user.passwordHash());
        if (!user.active() || !passwordMatches) {
            if (user.active()) {
                lockout.registerFailure(username);
            }
            throw invalidCredentials();
        }

        lockout.resetFailures(username);
        String token = tokens.issue(user);
        return new LoginResponse(token, tokens.ttlSeconds(),
                new UserSummary(user.id(), user.username(), user.role()));
    }

    public MeResponse me(TokenClaims claims) {
        User user = users.findById(claims.userId());
        if (user == null || !user.active() || user.tokenVersion() != claims.tokenVersion()) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Token invalido o expirado");
        }
        return new MeResponse(user.id(), user.username(), user.role(), claims.expiresAt());
    }

    private static ApiException invalidCredentials() {
        return new ApiException(HttpStatus.UNAUTHORIZED, "Credenciales invalidas");
    }
}
