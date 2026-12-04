package com.devsecops.lab1.web;

import com.devsecops.lab1.model.LoginRequest;
import com.devsecops.lab1.model.LoginResponse;
import com.devsecops.lab1.model.MeResponse;
import com.devsecops.lab1.security.TokenService;
import com.devsecops.lab1.service.AuthService;
import com.devsecops.lab1.service.RateLimitService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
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
    private final RateLimitService rateLimit;

    public AuthController(AuthService authService, TokenService tokenService, RateLimitService rateLimit) {
        this.authService = authService;
        this.tokenService = tokenService;
        this.rateLimit = rateLimit;
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @PostMapping("/login")
    public LoginResponse login(@Valid @RequestBody LoginRequest request, HttpServletRequest http) {
        if (!rateLimit.tryAcquire(http.getRemoteAddr())) {
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "Demasiados intentos. Intenta mas tarde.");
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
}
