package com.training.apigateway.auth;

import com.training.apigateway.auth.dto.AuthResponse;
import com.training.apigateway.auth.dto.LoginRequest;
import com.training.apigateway.auth.dto.RefreshRequest;
import com.training.apigateway.auth.dto.RegisterRequest;
import com.training.apigateway.auth.dto.UserResponse;
import com.training.apigateway.auth.entity.RefreshToken;
import com.training.apigateway.auth.entity.User;
import com.training.apigateway.auth.exception.EmailAlreadyRegisteredException;
import com.training.apigateway.auth.exception.InvalidCredentialsException;
import com.training.apigateway.auth.exception.InvalidRefreshTokenException;
import com.training.apigateway.auth.repository.RefreshTokenRepository;
import com.training.apigateway.auth.repository.UserRepository;
import com.training.apigateway.security.JwtService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.HexFormat;

/**
 * Owns user registration/login/refresh/logout. Persistence here is blocking
 * JPA (same style as every other service in this system) wrapped in
 * Mono.fromCallable + boundedElastic so it doesn't block the gateway's
 * reactive event loop - auth traffic is low-volume, so this trade-off buys
 * consistency with the rest of the codebase over full end-to-end reactivity.
 */
@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    public Mono<AuthResponse> register(RegisterRequest request) {
        return Mono.fromCallable(() -> registerBlocking(request)).subscribeOn(Schedulers.boundedElastic());
    }

    public Mono<AuthResponse> login(LoginRequest request) {
        return Mono.fromCallable(() -> loginBlocking(request)).subscribeOn(Schedulers.boundedElastic());
    }

    public Mono<AuthResponse> refresh(RefreshRequest request) {
        return Mono.fromCallable(() -> refreshBlocking(request)).subscribeOn(Schedulers.boundedElastic());
    }

    public Mono<Void> logout(RefreshRequest request) {
        return Mono.fromRunnable(() -> logoutBlocking(request)).subscribeOn(Schedulers.boundedElastic()).then();
    }

    private AuthResponse registerBlocking(RegisterRequest request) {
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new EmailAlreadyRegisteredException(request.getEmail());
        }
        User user = User.builder()
                .email(request.getEmail())
                .name(request.getName())
                .passwordHash(passwordEncoder.encode(request.getPassword()))
                .role("USER")
                .build();
        userRepository.save(user);
        return issueTokens(user);
    }

    private AuthResponse loginBlocking(LoginRequest request) {
        User user = userRepository.findByEmail(request.getEmail()).orElseThrow(InvalidCredentialsException::new);
        if (!passwordEncoder.matches(request.getPassword(), user.getPasswordHash())) {
            throw new InvalidCredentialsException();
        }
        return issueTokens(user);
    }

    private AuthResponse refreshBlocking(RefreshRequest request) {
        Claims claims;
        try {
            claims = jwtService.parseClaims(request.getRefreshToken());
        } catch (JwtException e) {
            throw new InvalidRefreshTokenException();
        }
        if (!JwtService.TYPE_REFRESH.equals(claims.get(JwtService.CLAIM_TYPE))) {
            throw new InvalidRefreshTokenException();
        }

        String tokenHash = hash(request.getRefreshToken());
        RefreshToken stored = refreshTokenRepository.findByTokenHashAndRevokedFalse(tokenHash)
                .orElseThrow(InvalidRefreshTokenException::new);
        if (stored.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new InvalidRefreshTokenException();
        }

        Long userId = Long.valueOf(claims.getSubject());
        User user = userRepository.findById(userId).orElseThrow(InvalidRefreshTokenException::new);

        // Rotate: the presented refresh token is single-use.
        stored.setRevoked(true);
        refreshTokenRepository.save(stored);

        return issueTokens(user);
    }

    private void logoutBlocking(RefreshRequest request) {
        String tokenHash = hash(request.getRefreshToken());
        refreshTokenRepository.findByTokenHashAndRevokedFalse(tokenHash).ifPresent(stored -> {
            stored.setRevoked(true);
            refreshTokenRepository.save(stored);
        });
    }

    private AuthResponse issueTokens(User user) {
        String accessToken = jwtService.generateAccessToken(user.getId(), user.getEmail(), user.getName(), user.getRole());
        String refreshToken = jwtService.generateRefreshToken(user.getId(), user.getEmail(), user.getName(), user.getRole());

        RefreshToken entity = RefreshToken.builder()
                .userId(user.getId())
                .tokenHash(hash(refreshToken))
                .expiresAt(LocalDateTime.now().plus(Duration.ofMillis(jwtService.getRefreshTokenTtlMs())))
                .revoked(false)
                .build();
        refreshTokenRepository.save(entity);

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .tokenType("Bearer")
                .expiresIn(jwtService.getAccessTokenTtlSeconds())
                .user(UserResponse.from(user))
                .build();
    }

    private String hash(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
