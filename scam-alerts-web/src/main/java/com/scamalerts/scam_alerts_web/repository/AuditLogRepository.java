package com.scamalerts.scam_alerts_web.repository;

import com.scamalerts.scam_alerts_web.entity.AuditLog;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;

/**
 * Parameterized Spring Data JPA repository for {@link AuditLog}.
 * Append-only audit trail (INSERT and SELECT only).
 */
@Repository
public interface AuditLogRepository extends JpaRepository<AuditLog, Long> {

    @Query("SELECT a FROM AuditLog a LEFT JOIN FETCH a.actorUser ORDER BY a.createdAt DESC")
    List<AuditLog> findRecentWithActor(Pageable pageable);

    @Query("SELECT a FROM AuditLog a LEFT JOIN FETCH a.actorUser WHERE a.actorUser.id = :actorUserId ORDER BY a.createdAt DESC")
    List<AuditLog> findByActorUserIdOrderByCreatedAtDesc(@Param("actorUserId") Long actorUserId);

    @Query("SELECT a FROM AuditLog a LEFT JOIN FETCH a.actorUser WHERE a.action = :action ORDER BY a.createdAt DESC")
    List<AuditLog> findByActionOrderByCreatedAtDesc(@Param("action") String action);
}
