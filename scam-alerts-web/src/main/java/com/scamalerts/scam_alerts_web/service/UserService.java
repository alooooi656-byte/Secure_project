package com.scamalerts.scam_alerts_web.service;

import com.scamalerts.scam_alerts_web.dto.UserResponse;
import com.scamalerts.scam_alerts_web.entity.Role;
import com.scamalerts.scam_alerts_web.entity.User;
import com.scamalerts.scam_alerts_web.exception.ResourceNotFoundException;
import com.scamalerts.scam_alerts_web.repository.UserRepository;
import com.scamalerts.scam_alerts_web.security.RequestMetadata;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * Service managing user retrieval and logical status/role updates (no physical DELETE).
 */
@Service
public class UserService {

    private final UserRepository userRepository;
    private final AuditLogService auditLogService;

    public UserService(UserRepository userRepository, AuditLogService auditLogService) {
        this.userRepository = userRepository;
        this.auditLogService = auditLogService;
    }

    @Transactional(readOnly = true)
    public UserResponse getUserProfile(Long userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found: " + userId));
        return UserResponse.from(user);
    }

    @Transactional(readOnly = true)
    public List<UserResponse> listAllUsers() {
        return userRepository.findAllOrderByCreatedAtDesc()
                .stream()
                .map(UserResponse::from)
                .toList();
    }

    @Transactional
    public UserResponse updateUserStatus(Long targetUserId,
                                         Boolean isActive,
                                         Long actorUserId,
                                         RequestMetadata metadata) {
        if (isActive == null) {
            throw new IllegalArgumentException("isActive must not be null.");
        }
        User target = userRepository.findById(targetUserId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found: " + targetUserId));

        if (targetUserId.equals(actorUserId) && !isActive) {
            throw new IllegalArgumentException("Administrators cannot deactivate their own account.");
        }

        target.setIsActive(isActive);
        User updated = userRepository.save(target);

        auditLogService.recordAction(
                actorUserId,
                isActive ? "USER_ACTIVATED" : "USER_DEACTIVATED",
                "users",
                String.valueOf(updated.getId()),
                metadata
        );

        return UserResponse.from(updated);
    }

    @Transactional
    public UserResponse updateUserRole(Long targetUserId,
                                       Role newRole,
                                       Long actorUserId,
                                       RequestMetadata metadata) {
        if (newRole == null) {
            throw new IllegalArgumentException("role must not be null.");
        }
        User target = userRepository.findById(targetUserId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found: " + targetUserId));

        target.setRole(newRole);
        User updated = userRepository.save(target);

        auditLogService.recordAction(
                actorUserId,
                "USER_ROLE_UPDATED_" + newRole.name(),
                "users",
                String.valueOf(updated.getId()),
                metadata
        );

        return UserResponse.from(updated);
    }
}
