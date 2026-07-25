package com.training.apigateway.security;

import io.jsonwebtoken.JwtException;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.ReactiveAuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.util.List;

/** Validates the bearer token pulled out by {@link JwtServerAuthenticationConverter} and builds the authenticated principal. */
@Component
@RequiredArgsConstructor
public class JwtReactiveAuthenticationManager implements ReactiveAuthenticationManager {

    private final JwtService jwtService;

    @Override
    public Mono<Authentication> authenticate(Authentication authentication) {
        String token = (String) authentication.getCredentials();
        return Mono.fromCallable(() -> jwtService.parseClaims(token))
                .onErrorMap(JwtException.class, ex -> new BadCredentialsException("Invalid or expired token", ex))
                .flatMap(claims -> {
                    String role = String.valueOf(claims.get(JwtService.CLAIM_ROLE));
                    if (!JwtService.TYPE_ACCESS.equals(claims.get(JwtService.CLAIM_TYPE))) {
                        return Mono.error(new BadCredentialsException("A refresh token cannot be used to authenticate a request"));
                    }
                    JwtPrincipal principal = new JwtPrincipal(
                            Long.valueOf(claims.getSubject()),
                            String.valueOf(claims.get(JwtService.CLAIM_EMAIL)),
                            String.valueOf(claims.get(JwtService.CLAIM_NAME)),
                            role);
                    Authentication authenticated = new UsernamePasswordAuthenticationToken(
                            principal, token, List.of(new SimpleGrantedAuthority("ROLE_" + role)));
                    return Mono.just(authenticated);
                });
    }
}
