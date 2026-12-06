package com.scamalerts.scam_alerts_web.dto;

public record AddEvidenceRequest(
        String evidenceType,
        String valueOrPath
) {
}
