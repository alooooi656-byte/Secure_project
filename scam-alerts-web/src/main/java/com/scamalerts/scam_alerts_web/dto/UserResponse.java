package com.scamalerts.scam_alerts_web.dto;

import com.scamalerts.scam_alerts_web.entity.Role;
import com.scamalerts.scam_alerts_web.entity.User;

import java.time.Instant;

/**
 * Public-safe user projection. Never exposes passwordHash.
 */
public record UserResponse(
        Long id,
        String username,
        String email,
        Role role,
        Boolean isActive,
        Instant createdAt
) {
    public static UserResponse from(User user) {
        return new UserResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getRole(),
                user.getIsActive(),
                user.getCreatedAt()
        );
    }
}
