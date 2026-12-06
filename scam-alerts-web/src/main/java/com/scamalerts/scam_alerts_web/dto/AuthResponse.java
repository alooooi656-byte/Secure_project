package com.scamalerts.scam_alerts_web.dto;

public record AuthResponse(
        boolean authenticated,
        String message,
        UserResponse user
) {
}
