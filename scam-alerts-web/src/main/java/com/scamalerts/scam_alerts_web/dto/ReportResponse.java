package com.scamalerts.scam_alerts_web.dto;

import com.scamalerts.scam_alerts_web.entity.ReportStatus;

import java.time.Instant;

public record ReportResponse(
        Long id,
        Long reporterId,
        String reporterUsername,
        String scamType,
        String contactOrIban,
        boolean contactDecrypted,
        String description,
        ReportStatus status,
        Long reviewedById,
        String reviewedByUsername,
        Instant createdAt,
        Instant updatedAt
) {
}
