package com.scamalerts.scam_alerts_web.dto;

public record VerifyEmailRequest(
        String email,
        String code
) {
}
