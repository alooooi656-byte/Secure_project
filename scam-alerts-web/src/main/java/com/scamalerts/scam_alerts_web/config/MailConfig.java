package com.scamalerts.scam_alerts_web.config;

import jakarta.mail.internet.MimeMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.JavaMailSenderImpl;

import java.io.InputStream;

/**
 * Provides a safe fallback {@link JavaMailSender} bean when external SMTP properties
 * (such as {@code spring.mail.host}) are not configured in local/dev environments.
 */
@Configuration
public class MailConfig {

    private static final Logger log = LoggerFactory.getLogger(MailConfig.class);

    @Bean
    @ConditionalOnMissingBean(JavaMailSender.class)
    public JavaMailSender fallbackMailSender() {
        // إنشاء مُرسِل بريد احتياطي آمن عند غياب إعدادات SMTP الخارجية لمنع فشل إقلاع التطبيق في بيئة التطوير المحلية
        log.warn("No SMTP host configured; registering no-op fallback JavaMailSender bean. Set MAIL_HOST, MAIL_USERNAME, and MAIL_PASSWORD for live email delivery.");
        return new NoOpJavaMailSender();
    }

    private static final class NoOpJavaMailSender implements JavaMailSender {

        private final JavaMailSenderImpl delegate = new JavaMailSenderImpl();

        @Override
        public MimeMessage createMimeMessage() {
            return delegate.createMimeMessage();
        }

        @Override
        public MimeMessage createMimeMessage(InputStream contentStream) throws MailException {
            return delegate.createMimeMessage(contentStream);
        }

        @Override
        public void send(MimeMessage... mimeMessages) throws MailException {
            // لا يتم إرسال رسائل فعلية في الوضع الاحتياطي دون إعدادات SMTP حقيقية
        }

        @Override
        public void send(SimpleMailMessage... simpleMessages) throws MailException {
            // لا يتم إرسال رسائل فعلية في الوضع الاحتياطي دون إعدادات SMTP حقيقية
        }
    }

}
