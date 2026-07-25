package com.training.apigateway.security;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.server.ServerAuthenticationEntryPoint;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/** Returns a plain 401 JSON body instead of Spring Security's default redirect/basic-auth challenge. */
public class JsonAuthenticationEntryPoint implements ServerAuthenticationEntryPoint {

    @Override
    public Mono<Void> commence(ServerWebExchange exchange, AuthenticationException ex) {
        return ReactiveJsonErrorWriter.write(exchange, HttpStatus.UNAUTHORIZED, "Authentication required");
    }
}
