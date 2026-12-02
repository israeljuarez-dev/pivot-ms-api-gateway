package com.proyecto_final.ms_api_gateway.infrastructure.config.security;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Propiedades del JWT que el gateway valida (prefijo auth.jwt).
 * El secret debe ser EXACTAMENTE el mismo que usa ms-auth para firmar, porque la
 * firma es simétrica (HMAC): quien verifica necesita la misma clave que quien firmó.
 *
 * @param secret      clave HMAC compartida con ms-auth
 * @param publicPaths patrones de ruta que no requieren token (Ant-style)
 */
@ConfigurationProperties(prefix = "auth.jwt")
public record GatewayJwtProperties(String secret, List<String> publicPaths) {
}
