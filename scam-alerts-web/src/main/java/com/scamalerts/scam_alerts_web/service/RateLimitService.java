package com.scamalerts.scam_alerts_web.service;

import com.scamalerts.scam_alerts_web.entity.RateLimitLog;
import com.scamalerts.scam_alerts_web.exception.RateLimitExceededException;
import com.scamalerts.scam_alerts_web.repository.RateLimitLogRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Database-backed rate limiter persisted in {@code rate_limit_logs}.
 * Strictly uses SELECT, INSERT, and UPDATE only (no physical DELETE).
 */
@Service
public class RateLimitService {

    private final RateLimitLogRepository rateLimitLogRepository;
    private final int defaultMaxRequests;
    private final long defaultWindowSeconds;
    private final long defaultBlockSeconds;
    private final int authMaxRequests;
    private final long authWindowSeconds;
    private final long authBlockSeconds;

    public RateLimitService(
            RateLimitLogRepository rateLimitLogRepository,
            @Value("${app.security.rate-limit.max-requests:60}") int defaultMaxRequests,
            @Value("${app.security.rate-limit.window-seconds:60}") long defaultWindowSeconds,
            @Value("${app.security.rate-limit.block-seconds:120}") long defaultBlockSeconds,
            @Value("${app.security.rate-limit.auth-max-requests:10}") int authMaxRequests,
            @Value("${app.security.rate-limit.auth-window-seconds:60}") long authWindowSeconds,
            @Value("${app.security.rate-limit.auth-block-seconds:300}") long authBlockSeconds) {
        this.rateLimitLogRepository = rateLimitLogRepository;
        this.defaultMaxRequests = defaultMaxRequests;
        this.defaultWindowSeconds = defaultWindowSeconds;
        this.defaultBlockSeconds = defaultBlockSeconds;
        this.authMaxRequests = authMaxRequests;
        this.authWindowSeconds = authWindowSeconds;
        this.authBlockSeconds = authBlockSeconds;
    }

    /**
     * Checks and consumes one request quota for the given clientKey and endpoint.
     */
    @Transactional(noRollbackFor = RateLimitExceededException.class)
    public synchronized void checkAndConsume(String clientKey, String endpoint) {
        boolean isAuthEndpoint = endpoint != null && endpoint.startsWith("/api/auth");
        if (isAuthEndpoint) {
            checkAndConsume(clientKey, endpoint, authMaxRequests, authWindowSeconds, authBlockSeconds);
        } else {
            checkAndConsume(clientKey, endpoint, defaultMaxRequests, defaultWindowSeconds, defaultBlockSeconds);
        }
    }

    /**
     * Checks and consumes one request quota using explicit limits.
     * Uses noRollbackFor so block state updates persist in MySQL when throwing 429.
     */
    @Transactional(noRollbackFor = RateLimitExceededException.class)
    public synchronized void checkAndConsume(String clientKey,
                                             String endpoint,
                                             int maxRequests,
                                             long windowSeconds,
                                             long blockSeconds) {
        String normalizedKey = truncate(clientKey == null || clientKey.isBlank() ? "unknown" : clientKey.trim(), 150);
        String normalizedEndpoint = truncate(endpoint == null || endpoint.isBlank() ? "/" : endpoint.trim(), 200);
        Instant now = Instant.now();

        Optional<RateLimitLog> existingOpt =
                rateLimitLogRepository.findLatestByClientKeyAndEndpoint(normalizedKey, normalizedEndpoint);

        if (existingOpt.isEmpty()) {
            RateLimitLog fresh = new RateLimitLog();
            fresh.setClientKey(normalizedKey);
            fresh.setEndpoint(normalizedEndpoint);
            fresh.setRequestCount(1);
            fresh.setWindowStart(now);
            fresh.setBlockedUntil(null);
            rateLimitLogRepository.save(fresh);
            return;
        }

        RateLimitLog log = existingOpt.get();

        // Check active block first
        if (log.getBlockedUntil() != null && log.getBlockedUntil().isAfter(now)) {
            long retryAfter = Math.max(1L, Duration.between(now, log.getBlockedUntil()).getSeconds());
            throw new RateLimitExceededException(
                    "Too many requests. Please try again in " + retryAfter + " seconds.",
                    retryAfter
            );
        }

        // Reset counter via UPDATE (never DELETE) once the window (or expired block) has elapsed
        boolean windowExpired = log.getWindowStart() == null
                || log.getWindowStart().plusSeconds(windowSeconds).isBefore(now);
        boolean wasBlockedAndExpired = log.getBlockedUntil() != null && !log.getBlockedUntil().isAfter(now);

        if (windowExpired || wasBlockedAndExpired) {
            log.setRequestCount(1);
            log.setWindowStart(now);
            log.setBlockedUntil(null);
            rateLimitLogRepository.save(log);
            return;
        }

        int nextCount = (log.getRequestCount() != null ? log.getRequestCount() : 0) + 1;
        log.setRequestCount(nextCount);

        if (nextCount > maxRequests) {
            Instant blockedUntil = now.plusSeconds(blockSeconds);
            log.setBlockedUntil(blockedUntil);
            rateLimitLogRepository.save(log);
            throw new RateLimitExceededException(
                    "Rate limit exceeded for endpoint " + normalizedEndpoint + ". Temporarily blocked.",
                    blockSeconds
            );
        }

        rateLimitLogRepository.save(log);
    }

    private String truncate(String value, int maxLen) {
        return value.length() <= maxLen ? value : value.substring(0, maxLen);
    }
}
