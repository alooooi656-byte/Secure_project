package com.scamalerts.scam_alerts_web.service;

import com.scamalerts.scam_alerts_web.entity.User;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Generates, hashes, stores temporarily, and verifies short-lived 6-digit email OTP codes.
 * Plain-text OTP codes are never stored in memory or persisted to the database.
 */
@Service
public class EmailVerificationService {

    public enum VerificationOutcome {
        VALID,
        INVALID,
        EXPIRED_OR_MISSING,
        LOCKED_OUT
    }

    private record VerificationEntry(String hashedCode, Instant expiresAt, int failedAttempts) {
    }

    private final SecureRandom secureRandom = new SecureRandom();
    private final Map<Long, VerificationEntry> pendingVerifications = new ConcurrentHashMap<>();
    private final PasswordEncoder passwordEncoder;
    private final long otpTtlSeconds;
    private final int maxAttempts;

    public EmailVerificationService(
            PasswordEncoder passwordEncoder,
            @Value("${app.security.verification.otp-ttl-seconds:600}") long otpTtlSeconds,
            @Value("${app.security.verification.max-attempts:5}") int maxAttempts) {
        this.passwordEncoder = passwordEncoder;
        this.otpTtlSeconds = otpTtlSeconds;
        this.maxAttempts = maxAttempts;
    }

    /**
     * Generates a cryptographically random 6-digit OTP, stores only its BCrypt hash with expiration,
     * and returns the raw OTP strictly for immediate email dispatch.
     */
    public String issueVerificationCode(User user) {
        // توليد رمز تحقق مكوّن من 6 أرقام باستخدام مولّد عشوائي آمن تشفيرياً (SecureRandom) لمنع التنبؤ بالرمز
        int numericCode = secureRandom.nextInt(1_000_000);
        String rawCode = String.format("%06d", numericCode);

        // تجزئة رمز التحقق بواسطة BCrypt قبل حفظه مؤقتاً في الذاكرة بحيث لا يُخزَّن أي رمز تحقق كنص صريح أبداً
        String hashedCode = passwordEncoder.encode(rawCode);
        Instant expiresAt = Instant.now().plusSeconds(otpTtlSeconds);

        pendingVerifications.put(user.getId(), new VerificationEntry(hashedCode, expiresAt, 0));
        return rawCode;
    }

    /**
     * Verifies a user-submitted OTP against the stored BCrypt hash, enforcing expiration and attempt limits.
     */
    public VerificationOutcome verifyCode(User user, String submittedCode) {
        if (user == null || submittedCode == null || submittedCode.isBlank()) {
            return VerificationOutcome.INVALID;
        }

        VerificationEntry entry = pendingVerifications.get(user.getId());
        if (entry == null) {
            return VerificationOutcome.EXPIRED_OR_MISSING;
        }

        // التحقق من عدم انتهاء صلاحية رمز التحقق قبل فحص التطابق وإزالة الرموز المنتهية فوراً
        if (Instant.now().isAfter(entry.expiresAt())) {
            pendingVerifications.remove(user.getId(), entry);
            return VerificationOutcome.EXPIRED_OR_MISSING;
        }

        // مطابقة الرمز المُدخل مع التجزئة المحفوظة باستخدام BCryptPasswordEncoder (مقارنة آمنة زمنياً)
        if (passwordEncoder.matches(submittedCode.trim(), entry.hashedCode())) {
            pendingVerifications.remove(user.getId(), entry);
            return VerificationOutcome.VALID;
        }

        int nextAttempts = entry.failedAttempts() + 1;
        if (nextAttempts >= maxAttempts) {
            // إبطال الرمز مؤقتاً عند تجاوز عدد المحاولات الفاشلة للحد من هجمات التخمين
            pendingVerifications.remove(user.getId(), entry);
            return VerificationOutcome.LOCKED_OUT;
        }

        pendingVerifications.put(user.getId(),
                new VerificationEntry(entry.hashedCode(), entry.expiresAt(), nextAttempts));
        return VerificationOutcome.INVALID;
    }

    public long getOtpTtlMinutes() {
        return Math.max(1L, otpTtlSeconds / 60L);
    }
}
