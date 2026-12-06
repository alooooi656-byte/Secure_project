package com.scamalerts.scam_alerts_web.dto;

public record RegisterRequest(
        String username,
        String email,
        String password
) {
}
