package com.devsecops.lab1.security;

import com.devsecops.lab1.model.TokenClaims;
import com.devsecops.lab1.model.User;
import com.devsecops.lab1.web.ApiException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

@Service
public class TokenService {

    private final SecretKeySpec key;
    private final long ttlSeconds;

    public TokenService(@Value("${app.token.secret}") String secret,
                        @Value("${app.token.ttl-seconds:900}") long ttlSeconds) {
        if (secret == null || secret.length() < 32) {
            throw new IllegalStateException("TOKEN_SECRET debe tener al menos 32 caracteres");
        }
        this.key = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        this.ttlSeconds = ttlSeconds;
    }

    public String issue(User user) {
        long expiresAt = Instant.now().getEpochSecond() + ttlSeconds;
        String payload = user.id() + "|" + user.username() + "|" + user.role() + "|" + expiresAt
                + "|" + user.tokenVersion();
        String encodedPayload = encode(payload.getBytes(StandardCharsets.UTF_8));
        return encodedPayload + "." + sign(encodedPayload);
    }

    public TokenClaims parse(String token) {
        String[] parts = token.split("\\.", 2);
        if (parts.length != 2) {
            throw invalid();
        }

        String expected = sign(parts[0]);
        if (!MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),
                parts[1].getBytes(StandardCharsets.UTF_8))) {
            throw invalid();
        }

        String payload;
        try {
            payload = new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw invalid();
        }

        String[] fields = payload.split("\\|", 5);
        if (fields.length != 5) {
            throw invalid();
        }

        try {
            long userId = Long.parseLong(fields[0]);
            long expiresAt = Long.parseLong(fields[3]);
            int tokenVersion = Integer.parseInt(fields[4]);
            if (expiresAt < Instant.now().getEpochSecond()) {
                throw invalid();
            }
            return new TokenClaims(userId, fields[1], fields[2], expiresAt, tokenVersion);
        } catch (NumberFormatException e) {
            throw invalid();
        }
    }

    public long ttlSeconds() {
        return ttlSeconds;
    }

    private String sign(String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            return encode(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("No se pudo firmar el token", e);
        }
    }

    private static String encode(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    private static ApiException invalid() {
        return new ApiException(HttpStatus.UNAUTHORIZED, "Token invalido o expirado");
    }
}
