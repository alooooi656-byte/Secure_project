package com.scamalerts.scam_alerts_web.security;

import com.scamalerts.scam_alerts_web.dto.ErrorResponse;
import com.scamalerts.scam_alerts_web.exception.RateLimitExceededException;
import com.scamalerts.scam_alerts_web.service.RateLimitService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.time.Instant;

/**
 * Applies database-backed rate limiting on API endpoints via {@link RateLimitService}.
 */
public class RateLimitingFilter extends OncePerRequestFilter {

    private final RateLimitService rateLimitService;
    private final ObjectMapper objectMapper;

    public RateLimitingFilter(RateLimitService rateLimitService, ObjectMapper objectMapper) {
        this.rateLimitService = rateLimitService;
        this.objectMapper = objectMapper;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path == null || !path.startsWith("/api/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        RequestMetadata metadata = RequestMetadata.from(request);
        String clientIp = metadata.getIpAddress() != null ? metadata.getIpAddress() : "unknown";
        String clientKey = "ip:" + clientIp;
        String endpoint = request.getMethod() + " " + request.getRequestURI();

        try {
            rateLimitService.checkAndConsume(clientKey, endpoint);
            filterChain.doFilter(request, response);
        } catch (RateLimitExceededException ex) {
            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.setHeader("Retry-After", String.valueOf(ex.getRetryAfterSeconds()));

            ErrorResponse body = new ErrorResponse(
                    Instant.now(),
                    HttpStatus.TOO_MANY_REQUESTS.value(),
                    HttpStatus.TOO_MANY_REQUESTS.getReasonPhrase(),
                    ex.getMessage(),
                    request.getRequestURI()
            );
            response.getWriter().write(objectMapper.writeValueAsString(body));
        }
    }
}
