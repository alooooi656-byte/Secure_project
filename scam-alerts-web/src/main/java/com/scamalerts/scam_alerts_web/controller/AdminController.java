package com.scamalerts.scam_alerts_web.controller;

import com.scamalerts.scam_alerts_web.dto.AuditLogResponse;
import com.scamalerts.scam_alerts_web.dto.UpdateUserRoleRequest;
import com.scamalerts.scam_alerts_web.dto.UpdateUserStatusRequest;
import com.scamalerts.scam_alerts_web.dto.UserResponse;
import com.scamalerts.scam_alerts_web.entity.Role;
import com.scamalerts.scam_alerts_web.security.CustomUserDetails;
import com.scamalerts.scam_alerts_web.security.RequestMetadata;
import com.scamalerts.scam_alerts_web.service.AuditLogService;
import com.scamalerts.scam_alerts_web.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * Administrative REST endpoints restricted to ADMIN role.
 */
@RestController
@RequestMapping("/api/admin")
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {

    private final UserService userService;
    private final AuditLogService auditLogService;

    public AdminController(UserService userService, AuditLogService auditLogService) {
        this.userService = userService;
        this.auditLogService = auditLogService;
    }

    @GetMapping("/users")
    public ResponseEntity<List<UserResponse>> listUsers() {
        return ResponseEntity.ok(userService.listAllUsers());
    }

    @PatchMapping("/users/{id}/status")
    public ResponseEntity<UserResponse> updateUserStatus(@PathVariable Long id,
                                                         @RequestBody UpdateUserStatusRequest request,
                                                         @AuthenticationPrincipal CustomUserDetails principal,
                                                         HttpServletRequest httpRequest) {
        Boolean isActive = request != null ? request.isActive() : null;
        UserResponse updated = userService.updateUserStatus(
                id,
                isActive,
                principal.getUserId(),
                RequestMetadata.from(httpRequest)
        );
        return ResponseEntity.ok(updated);
    }

    @PatchMapping("/users/{id}/role")
    public ResponseEntity<UserResponse> updateUserRole(@PathVariable Long id,
                                                       @RequestBody UpdateUserRoleRequest request,
                                                       @AuthenticationPrincipal CustomUserDetails principal,
                                                       HttpServletRequest httpRequest) {
        Role role = request != null ? request.role() : null;
        UserResponse updated = userService.updateUserRole(
                id,
                role,
                principal.getUserId(),
                RequestMetadata.from(httpRequest)
        );
        return ResponseEntity.ok(updated);
    }

    @GetMapping("/audit-logs")
    public ResponseEntity<List<AuditLogResponse>> getAuditLogs(
            @RequestParam(required = false) Long actorUserId,
            @RequestParam(defaultValue = "50") int limit) {
        if (actorUserId != null) {
            return ResponseEntity.ok(auditLogService.getLogsByActor(actorUserId));
        }
        return ResponseEntity.ok(auditLogService.getRecentLogs(limit));
    }
}
