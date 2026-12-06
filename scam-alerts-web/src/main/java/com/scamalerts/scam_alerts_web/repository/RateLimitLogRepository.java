package com.scamalerts.scam_alerts_web.repository;

import com.scamalerts.scam_alerts_web.entity.RateLimitLog;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Optional;

/**
 * Parameterized Spring Data JPA repository for {@link RateLimitLog}.
 * Uses SELECT, INSERT, and UPDATE only (no physical DELETE).
 */
@Repository
public interface RateLimitLogRepository extends JpaRepository<RateLimitLog, Long> {

    @Query("SELECT r FROM RateLimitLog r WHERE r.clientKey = :clientKey AND r.endpoint = :endpoint ORDER BY r.id DESC LIMIT 1")
    Optional<RateLimitLog> findLatestByClientKeyAndEndpoint(@Param("clientKey") String clientKey,
                                                            @Param("endpoint") String endpoint);
}
