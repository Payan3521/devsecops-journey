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

    public AuthService(UserRepository users,
                       LockoutService lockout,
                       PasswordEncoder passwordEncoder,
                       TokenService tokens) {
        this.users = users;
        this.lockout = lockout;
        this.passwordEncoder = passwordEncoder;
        this.tokens = tokens;
    }

    public LoginResponse login(String username, String password) {
        boolean locked = false;
        try {
            locked = lockout.isLocked(username);
        } catch (Exception e) {
            log.warn("No se pudo consultar el estado de bloqueo para {}", username, e);
        }

        if (locked) {
            throw new ApiException(HttpStatus.LOCKED, "Cuenta bloqueada temporalmente. Intenta mas tarde.");
        }

        User user = users.findByUsername(username);
        if (user == null) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Usuario no encontrado");
        }
        if (!user.active()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "Cuenta inactiva");
        }

        if (!passwordEncoder.matches(password, user.passwordHash())) {
            lockout.registerFailure(username);
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Contrasena incorrecta");
        }

        lockout.resetFailures(username);
        String token = tokens.issue(user);
        return new LoginResponse(token, tokens.ttlSeconds(),
                new UserSummary(user.id(), user.username(), user.role()));
    }

    public MeResponse me(TokenClaims claims) {
        return new MeResponse(claims.userId(), claims.username(), claims.role(), claims.expiresAt());
    }
}
