package com.scamalerts.scam_alerts_web.security;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Extracts and normalizes request metadata (client IP and User-Agent) safely for audit logging and rate limiting.
 */
public final class RequestMetadata {

    private static final int MAX_IP_LENGTH = 64;
    private static final int MAX_USER_AGENT_LENGTH = 255;

    private final String ipAddress;
    private final String userAgent;

    private RequestMetadata(String ipAddress, String userAgent) {
        this.ipAddress = ipAddress;
        this.userAgent = userAgent;
    }

    public static RequestMetadata from(HttpServletRequest request) {
        if (request == null) {
            return new RequestMetadata("unknown", "unknown");
        }
        String ip = extractClientIp(request);
        String ua = truncate(request.getHeader("User-Agent"), MAX_USER_AGENT_LENGTH);
        return new RequestMetadata(ip, ua);
    }

    public static RequestMetadata of(String ipAddress, String userAgent) {
        return new RequestMetadata(
                truncate(ipAddress, MAX_IP_LENGTH),
                truncate(userAgent, MAX_USER_AGENT_LENGTH)
        );
    }

    private static String extractClientIp(HttpServletRequest request) {
        String forwardedFor = request.getHeader("X-Forwarded-For");
        if (forwardedFor != null && !forwardedFor.isBlank()) {
            int commaIdx = forwardedFor.indexOf(',');
            String firstIp = commaIdx >= 0 ? forwardedFor.substring(0, commaIdx) : forwardedFor;
            return truncate(firstIp.trim(), MAX_IP_LENGTH);
        }
        String remoteAddr = request.getRemoteAddr();
        return truncate(remoteAddr != null ? remoteAddr.trim() : "unknown", MAX_IP_LENGTH);
    }

    private static String truncate(String value, int maxLen) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.length() <= maxLen ? trimmed : trimmed.substring(0, maxLen);
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public String getUserAgent() {
        return userAgent;
    }
}
