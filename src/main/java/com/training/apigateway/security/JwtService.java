package com.training.apigateway.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;

/**
 * Issues and validates the JWTs shared across the gateway and every
 * downstream service. All services trust the same HMAC secret (JWT_SECRET),
 * so a token this class signs is verifiable anywhere in the system without
 * an extra round trip.
 */
@Component
public class JwtService {

    public static final String CLAIM_EMAIL = "email";
    public static final String CLAIM_NAME = "name";
    public static final String CLAIM_ROLE = "role";
    public static final String CLAIM_TYPE = "type";
    public static final String TYPE_ACCESS = "access";
    public static final String TYPE_REFRESH = "refresh";

    private final SecretKey key;
    private final long accessTokenTtlMs;
    private final long refreshTokenTtlMs;

    public JwtService(@Value("${jwt.secret}") String secret,
                       @Value("${jwt.access-token-ttl-ms:900000}") long accessTokenTtlMs,
                       @Value("${jwt.refresh-token-ttl-ms:604800000}") long refreshTokenTtlMs) {
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.accessTokenTtlMs = accessTokenTtlMs;
        this.refreshTokenTtlMs = refreshTokenTtlMs;
    }

    public String generateAccessToken(Long userId, String email, String name, String role) {
        return buildToken(userId, email, name, role, TYPE_ACCESS, accessTokenTtlMs);
    }

    public String generateRefreshToken(Long userId, String email, String name, String role) {
        return buildToken(userId, email, name, role, TYPE_REFRESH, refreshTokenTtlMs);
    }

    private String buildToken(Long userId, String email, String name, String role, String type, long ttlMs) {
        Instant now = Instant.now();
        return Jwts.builder()
                .subject(String.valueOf(userId))
                .claim(CLAIM_EMAIL, email)
                .claim(CLAIM_NAME, name)
                .claim(CLAIM_ROLE, role)
                .claim(CLAIM_TYPE, type)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusMillis(ttlMs)))
                .signWith(key)
                .compact();
    }

    /**
     * Throws {@link JwtException} (or a subclass) if the token is malformed,
     * expired, or fails signature verification. Callers should treat any
     * exception from this method as "not authenticated".
     */
    public Claims parseClaims(String token) {
        return Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public long getAccessTokenTtlSeconds() {
        return accessTokenTtlMs / 1000;
    }

    public long getRefreshTokenTtlMs() {
        return refreshTokenTtlMs;
    }
}
