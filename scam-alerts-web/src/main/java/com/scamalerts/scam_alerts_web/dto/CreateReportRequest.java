package com.scamalerts.scam_alerts_web.dto;

public record CreateReportRequest(
        String scamType,
        String contactOrIban,
        String description
) {
}
