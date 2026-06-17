package com.example.gateway.filter;

import cn.hutool.core.convert.Convert;
import cn.hutool.jwt.JWT;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.List;

@Component
public class BearerTokenFilter implements GlobalFilter, Ordered {
    private static final Logger log = LoggerFactory.getLogger(BearerTokenFilter.class);

    @Value("${auth.jwt.secret-key}")
    private String secretKey;

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        String path = exchange.getRequest().getURI().getPath();
        if (path.endsWith("/auth/login")
                || path.endsWith("/auth/register")
                || path.endsWith("/auth/email/code")
                || path.endsWith("/error")
                || path.endsWith("/swagger-ui/**")
                || path.endsWith("/swagger-ui.html")
                || path.endsWith("/v3/api-docs/**")
                || path.endsWith("/hi")) {
            log.info("不需要登录验证 {}", path);
            return chain.filter(exchange);
        }

        // 检查 http 请求头中是否带有 Authorization: Bearer token
        String authHeader = exchange.getRequest().getHeaders().getFirst("Authorization");
        String token = null;
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            // 解析 "Bearer " 后面的 token
            token = authHeader.substring(7);
        }

        // 判断 token 是否为空
        if (token == null || token.isEmpty()) {
            log.info("token 为空，拦截该请求 {}", path);
            // 直接返回 401 不再往后走了
            exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
            return exchange.getResponse().setComplete();
        }

        // 验证 token 是否有效
        log.info("解析到请求头的 token={}", token);
        boolean isValidated = false;
        try {
            isValidated = validateToken(token);
        } catch (Exception e) {
            log.error("token={}, 解析异常：{}", token, e.getMessage());
        }
        if (!isValidated) {
            log.error("token 无效，请重新登录 {}", token);
            // 直接返回 401 不再往后走了
            exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
            return exchange.getResponse().setComplete();
        }

        // 校验角色 (超级管理员或管理员角色的用户才能访问 frontend-admin)
        boolean isAdminRequest = path.contains("/admin/");
        String origin = exchange.getRequest().getHeaders().getFirst("Origin");
        String referer = exchange.getRequest().getHeaders().getFirst("Referer");
        if ((origin != null && origin.contains("6173")) || (referer != null && referer.contains("6173"))) {
            isAdminRequest = true;
        }

        if (isAdminRequest) {
            try {
                JWT jwt = JWT.of(token);
                Object rolesPayload = jwt.getPayload("roles");
                List<String> roles = Convert.toList(String.class, rolesPayload);
                if (roles == null || (!roles.contains("SUPER_ADMIN") && !roles.contains("ADMIN"))) {
                    log.error("网关校验: 用户权限不足，拦截访问 admin 接口的请求 {}", path);
                    exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
                    return exchange.getResponse().setComplete();
                }
            } catch (Exception e) {
                log.error("网关校验: 解析 token 角色失败，拦截请求 {}", path, e);
                exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
                return exchange.getResponse().setComplete();
            }
        }

        return chain.filter(exchange);
    }

    @Override
    public int getOrder() {
        return 0;
    }

    private boolean validateToken(String token) {
        if(token == null || token.isBlank()){
            return false;
        }

        return JWT.of(token).setKey(secretKey.getBytes()).validate(0);
    }
}
