package com.scamalerts.scam_alerts_web;

import com.scamalerts.scam_alerts_web.service.EmailService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.security.SecureRandom;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertNotNull;

@SpringBootTest
class ScamAlertsWebApplicationTests {

	@Autowired
	private EmailService emailService;

	@Autowired
	private JavaMailSender javaMailSender;

	@DynamicPropertySource
	static void registerTestProperties(DynamicPropertyRegistry registry) {
		byte[] randomKey = new byte[32];
		new SecureRandom().nextBytes(randomKey);
		registry.add("app.security.aes-secret-key", () -> Base64.getEncoder().encodeToString(randomKey));
	}

	@Test
	void contextLoadsEvenWithoutExternalSmtpCredentials() {
		assertNotNull(javaMailSender);
		assertNotNull(emailService);
		assertDoesNotThrow(() -> emailService.sendVerificationCode("dev@localhost", "devuser", "123456", 10));
	}

}
