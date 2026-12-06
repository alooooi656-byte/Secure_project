package com.scamalerts.scam_alerts_web.dto;

import com.scamalerts.scam_alerts_web.entity.AuditLog;

import java.time.Instant;

public record AuditLogResponse(
        Long id,
        Long actorUserId,
        String actorUsername,
        String action,
        String targetTable,
        String targetId,
        String ipAddress,
        String userAgent,
        Instant createdAt
) {
    public static AuditLogResponse from(AuditLog log) {
        Long actorId = log.getActorUser() != null ? log.getActorUser().getId() : null;
        String actorName = log.getActorUser() != null ? log.getActorUser().getUsername() : null;
        return new AuditLogResponse(
                log.getId(),
                actorId,
                actorName,
                log.getAction(),
                log.getTargetTable(),
                log.getTargetId(),
                log.getIpAddress(),
                log.getUserAgent(),
                log.getCreatedAt()
        );
    }
}
