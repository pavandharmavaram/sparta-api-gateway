package com.training.apigateway.security;

/** The authenticated identity extracted from a validated access token's claims. */
public record JwtPrincipal(Long userId, String email, String name, String role) {
}
