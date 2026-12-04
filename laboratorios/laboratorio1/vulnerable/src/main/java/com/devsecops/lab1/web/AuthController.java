package com.devsecops.lab1.web;

import com.devsecops.lab1.model.LoginRequest;
import com.devsecops.lab1.model.LoginResponse;
import com.devsecops.lab1.model.MeResponse;
import com.devsecops.lab1.security.TokenService;
import com.devsecops.lab1.service.AuthService;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class AuthController {

    private static final String BEARER_PREFIX = "Bearer ";

    private final AuthService authService;
    private final TokenService tokenService;

    public AuthController(AuthService authService, TokenService tokenService) {
        this.authService = authService;
        this.tokenService = tokenService;
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @PostMapping("/login")
    public LoginResponse login(@RequestBody(required = false) LoginRequest request) {
        if (request == null || isBlank(request.username()) || isBlank(request.password())) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Usuario y contrasena son obligatorios");
        }
        return authService.login(request.username(), request.password());
    }

    @GetMapping("/me")
    public MeResponse me(@RequestHeader(value = "Authorization", required = false) String authorization) {
        if (authorization == null || !authorization.startsWith(BEARER_PREFIX)) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Token no proporcionado");
        }
        String token = authorization.substring(BEARER_PREFIX.length()).trim();
        return authService.me(tokenService.parse(token));
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
