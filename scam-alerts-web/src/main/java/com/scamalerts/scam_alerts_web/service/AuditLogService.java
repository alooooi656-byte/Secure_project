package com.scamalerts.scam_alerts_web.service;

import com.scamalerts.scam_alerts_web.dto.AuditLogResponse;
import com.scamalerts.scam_alerts_web.entity.AuditLog;
import com.scamalerts.scam_alerts_web.entity.User;
import com.scamalerts.scam_alerts_web.repository.AuditLogRepository;
import com.scamalerts.scam_alerts_web.repository.UserRepository;
import com.scamalerts.scam_alerts_web.security.RequestMetadata;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * Service responsible for append-only security and business audit logging in {@code audit_logs}.
 */
@Service
public class AuditLogService {

    private final AuditLogRepository auditLogRepository;
    private final UserRepository userRepository;

    public AuditLogService(AuditLogRepository auditLogRepository, UserRepository userRepository) {
        this.auditLogRepository = auditLogRepository;
        this.userRepository = userRepository;
    }

    /**
     * Records an audit event in the current transaction (suitable when actor/target rows may be newly inserted).
     */
    @Transactional(propagation = Propagation.REQUIRED)
    public void recordAction(Long actorUserId,
                             String action,
                             String targetTable,
                             String targetId,
                             RequestMetadata metadata) {
        User actor = actorUserId != null ? userRepository.getReferenceById(actorUserId) : null;
        saveEntry(actor, action, targetTable, targetId, metadata);
    }

    /**
     * Records an audit event in an independent transaction so security events (e.g., failed logins)
     * persist even if an outer operation fails or rolls back.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordSecurityEvent(Long actorUserId,
                                    String action,
                                    String targetTable,
                                    String targetId,
                                    RequestMetadata metadata) {
        User actor = actorUserId != null ? userRepository.findById(actorUserId).orElse(null) : null;
        saveEntry(actor, action, targetTable, targetId, metadata);
    }

    @Transactional(readOnly = true)
    public List<AuditLogResponse> getRecentLogs(int limit) {
        int safeLimit = Math.max(1, Math.min(limit, 200));
        return auditLogRepository.findRecentWithActor(PageRequest.of(0, safeLimit))
                .stream()
                .map(AuditLogResponse::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public List<AuditLogResponse> getLogsByActor(Long actorUserId) {
        return auditLogRepository.findByActorUserIdOrderByCreatedAtDesc(actorUserId)
                .stream()
                .map(AuditLogResponse::from)
                .toList();
    }

    private void saveEntry(User actor,
                           String action,
                           String targetTable,
                           String targetId,
                           RequestMetadata metadata) {
        AuditLog log = new AuditLog();
        log.setActorUser(actor);
        log.setAction(truncate(action, 100));
        log.setTargetTable(truncate(targetTable, 100));
        log.setTargetId(truncate(targetId, 100));
        if (metadata != null) {
            log.setIpAddress(truncate(metadata.getIpAddress(), 64));
            log.setUserAgent(truncate(metadata.getUserAgent(), 255));
        }
        auditLogRepository.save(log);
    }

    private String truncate(String value, int maxLen) {
        if (value == null) {
            return null;
        }
        return value.length() <= maxLen ? value : value.substring(0, maxLen);
    }
}
