package com.scamalerts.scam_alerts_web.security;

import com.scamalerts.scam_alerts_web.entity.User;
import com.scamalerts.scam_alerts_web.repository.UserRepository;
import com.scamalerts.scam_alerts_web.service.AuditLogService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * Audits Spring Security filter-chain authentication events (such as HTTP Basic logins).
 */
@Component
public class AuthenticationAuditListener {

    private final AuditLogService auditLogService;
    private final UserRepository userRepository;

    public AuthenticationAuditListener(AuditLogService auditLogService, UserRepository userRepository) {
        this.auditLogService = auditLogService;
        this.userRepository = userRepository;
    }

    @EventListener
    public void onAuthenticationSuccess(AuthenticationSuccessEvent event) {
        Object principal = event.getAuthentication().getPrincipal();
        if (principal instanceof CustomUserDetails userDetails) {
            auditLogService.recordSecurityEvent(
                    userDetails.getUserId(),
                    "AUTH_SUCCESS",
                    "users",
                    String.valueOf(userDetails.getUserId()),
                    currentRequestMetadata()
            );
        }
    }

    @EventListener
    public void onAuthenticationFailure(AbstractAuthenticationFailureEvent event) {
        String identifier = event.getAuthentication() != null ? event.getAuthentication().getName() : null;
        Long userId = null;
        if (identifier != null && !identifier.isBlank()) {
            userId = userRepository.findByUsernameOrEmail(identifier.trim())
                    .map(User::getId)
                    .orElse(null);
        }
        auditLogService.recordSecurityEvent(
                userId,
                "AUTH_FAILED",
                "users",
                userId != null ? String.valueOf(userId) : null,
                currentRequestMetadata()
        );
    }

    private RequestMetadata currentRequestMetadata() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs) {
            HttpServletRequest request = attrs.getRequest();
            return RequestMetadata.from(request);
        }
        return RequestMetadata.of("internal", "spring-security");
    }
}
