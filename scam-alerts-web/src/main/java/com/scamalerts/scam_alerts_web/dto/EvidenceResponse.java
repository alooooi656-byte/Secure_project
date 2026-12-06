package com.scamalerts.scam_alerts_web.dto;

import java.time.Instant;

public record EvidenceResponse(
        Long id,
        Long reportId,
        String evidenceType,
        String valueOrPath,
        boolean valueDecrypted,
        Instant uploadedAt
) {
}
