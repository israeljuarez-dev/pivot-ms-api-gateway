package com.proyecto_final.ms_api_gateway.infrastructure.security;

import com.proyecto_final.ms_api_gateway.infrastructure.config.security.GatewayJwtProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.util.List;
import javax.crypto.SecretKey;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Filtro global del gateway: exige un JWT válido en el header Authorization para
 * todas las rutas, salvo las públicas (login y registro de ms-auth). Es el único
 * punto del sistema que valida autorización; los microservicios internos confían
 * en que una petición que llega ya pasó por aquí.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class JwtAuthenticationGlobalFilter implements GlobalFilter, Ordered {

    private static final String BEARER_PREFIX = "Bearer ";
    private static final String USER_HEADER = "X-Auth-User";
    private static final String ROLES_HEADER = "X-Auth-Roles";

    private final GatewayJwtProperties gatewayJwtProperties;
    private final AntPathMatcher antPathMatcher = new AntPathMatcher();

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        String path = exchange.getRequest().getPath().value();
        if (isPublicPath(path)) {
            return chain.filter(exchange);
        }

        String token = extractToken(exchange.getRequest());
        if (token == null) {
            log.warn("Request rejected, missing Authorization header for path {}", path);
            return reject(exchange);
        }

        try {
            return chain.filter(withAuthenticatedUserHeaders(exchange, token));
        } catch (JwtException | IllegalArgumentException exception) {
            log.warn("Request rejected, invalid token for path {}: {}", path, exception.getMessage());
            return reject(exchange);
        }
    }

    /**
     * Se ejecuta antes que el enrutamiento hacia el microservicio destino,
     * así una petición rechazada nunca llega a consumir un backend real.
     */
    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE;
    }

    private boolean isPublicPath(String path) {
        return gatewayJwtProperties.publicPaths().stream()
                .anyMatch(pattern -> antPathMatcher.match(pattern, path));
    }

    private String extractToken(ServerHttpRequest request) {
        String header = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        return (header != null && header.startsWith(BEARER_PREFIX))
                ? header.substring(BEARER_PREFIX.length())
                : null;
    }

    /**
     * Valida la firma y expiración del token, y reenvía al microservicio destino
     * el usuario y los roles como headers, por si los necesita más adelante.
     */
    @SuppressWarnings("unchecked")
    private ServerWebExchange withAuthenticatedUserHeaders(ServerWebExchange exchange, String token) {
        Claims claims = Jwts.parser().verifyWith(signingKey()).build().parseSignedClaims(token).getPayload();
        String roles = String.join(",", claims.get("roles", List.class));

        ServerHttpRequest mutatedRequest = exchange.getRequest().mutate()
                .header(USER_HEADER, claims.getSubject())
                .header(ROLES_HEADER, roles)
                .build();
        return exchange.mutate().request(mutatedRequest).build();
    }

    private SecretKey signingKey() {
        return Keys.hmacShaKeyFor(gatewayJwtProperties.secret().getBytes(StandardCharsets.UTF_8));
    }

    private Mono<Void> reject(ServerWebExchange exchange) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(HttpStatus.UNAUTHORIZED);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        byte[] body = """
                {"status":401,"error":"Unauthorized","message":"Missing or invalid authentication token"}"""
                .getBytes(StandardCharsets.UTF_8);
        return response.writeWith(Mono.just(response.bufferFactory().wrap(body)));
    }
}
