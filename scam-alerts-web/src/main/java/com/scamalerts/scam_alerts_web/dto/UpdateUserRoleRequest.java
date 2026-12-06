package com.scamalerts.scam_alerts_web.dto;

import com.scamalerts.scam_alerts_web.entity.Role;

public record UpdateUserRoleRequest(
        Role role
) {
}
