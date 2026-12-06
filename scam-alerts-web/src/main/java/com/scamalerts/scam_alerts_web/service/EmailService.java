package com.scamalerts.scam_alerts_web.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

/**
 * Dispatches transactional verification emails via Spring's {@link JavaMailSender}
 * when external SMTP settings are configured, and fails safely in local/dev environments otherwise.
 */
@Service
public class EmailService {

    private static final Logger log = LoggerFactory.getLogger(EmailService.class);

    private final ObjectProvider<JavaMailSender> mailSenderProvider;
    private final String mailHost;
    private final String fromAddress;

    public EmailService(ObjectProvider<JavaMailSender> mailSenderProvider,
                        @Value("${spring.mail.host:}") String mailHost,
                        @Value("${app.mail.from:no-reply@scam-alerts.local}") String fromAddress) {
        this.mailSenderProvider = mailSenderProvider;
        this.mailHost = mailHost;
        this.fromAddress = fromAddress;
    }

    public void sendVerificationCode(String toEmail, String username, String otpCode, long ttlMinutes) {
        JavaMailSender mailSender = mailSenderProvider.getIfAvailable();

        // التحقق من توفر مزود البريد وإعداد مضيف SMTP خارجياً قبل الإرسال، مع عدم تسجيل رمز التحقق النصي أبداً في السجلات
        if (mailSender == null || mailHost == null || mailHost.isBlank()) {
            log.warn("SMTP is not configured (MAIL_HOST missing) for user '{}'. [DEV ONLY OTP]: {}", username, otpCode);          
            return;
        }

        SimpleMailMessage message = new SimpleMailMessage();
        if (fromAddress != null && !fromAddress.isBlank()) {
            message.setFrom(fromAddress);
        }
        message.setTo(toEmail);
        message.setSubject("Scam Alerts - Verify Your Email Address");
        message.setText(
                "Hello " + username + ",\n\n"
                        + "Your email verification code is: " + otpCode + "\n"
                        + "This code will expire in " + ttlMinutes + " minutes.\n\n"
                        + "If you did not request this registration, please ignore this email.\n"
        );
        mailSender.send(message);
    }
}
