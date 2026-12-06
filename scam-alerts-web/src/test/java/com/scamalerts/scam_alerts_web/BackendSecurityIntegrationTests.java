package com.scamalerts.scam_alerts_web;

import com.scamalerts.scam_alerts_web.dto.AddEvidenceRequest;
import com.scamalerts.scam_alerts_web.dto.CreateReportRequest;
import com.scamalerts.scam_alerts_web.dto.EvidenceResponse;
import com.scamalerts.scam_alerts_web.dto.RegisterRequest;
import com.scamalerts.scam_alerts_web.dto.ReportResponse;
import com.scamalerts.scam_alerts_web.dto.UserResponse;
import com.scamalerts.scam_alerts_web.entity.AuditLog;
import com.scamalerts.scam_alerts_web.entity.RateLimitLog;
import com.scamalerts.scam_alerts_web.entity.ReportEvidence;
import com.scamalerts.scam_alerts_web.entity.ReportStatus;
import com.scamalerts.scam_alerts_web.entity.Role;
import com.scamalerts.scam_alerts_web.entity.ScamReport;
import com.scamalerts.scam_alerts_web.entity.User;
import com.scamalerts.scam_alerts_web.exception.RateLimitExceededException;
import com.scamalerts.scam_alerts_web.repository.AuditLogRepository;
import com.scamalerts.scam_alerts_web.repository.RateLimitLogRepository;
import com.scamalerts.scam_alerts_web.repository.ReportEvidenceRepository;
import com.scamalerts.scam_alerts_web.repository.ScamReportRepository;
import com.scamalerts.scam_alerts_web.repository.UserRepository;
import com.scamalerts.scam_alerts_web.security.CustomUserDetails;
import com.scamalerts.scam_alerts_web.security.CustomUserDetailsService;
import com.scamalerts.scam_alerts_web.security.RequestMetadata;
import com.scamalerts.scam_alerts_web.service.AuthService;
import com.scamalerts.scam_alerts_web.service.EmailVerificationService;
import com.scamalerts.scam_alerts_web.service.RateLimitService;
import com.scamalerts.scam_alerts_web.service.ReportEvidenceService;
import com.scamalerts.scam_alerts_web.service.ScamReportService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.WebApplicationContext;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@Transactional
class BackendSecurityIntegrationTests {

    private static final Pattern OTP_PATTERN = Pattern.compile("(\\d{6})");

    @MockitoBean
    private JavaMailSender javaMailSender;

    @DynamicPropertySource
    static void registerTestProperties(DynamicPropertyRegistry registry) {
        byte[] randomKey = new byte[32];
        new SecureRandom().nextBytes(randomKey);
        registry.add("app.security.aes-secret-key", () -> Base64.getEncoder().encodeToString(randomKey));
        registry.add("spring.mail.host", () -> "localhost");
        registry.add("spring.mail.username", () -> "test-sender@localhost");
        registry.add("spring.mail.password", () -> "test-only-smtp-placeholder");
        registry.add("app.mail.from", () -> "noreply@localhost");
    }

    @Autowired
    private WebApplicationContext webApplicationContext;

    @Autowired
    private AuthService authService;

    @Autowired
    private EmailVerificationService emailVerificationService;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private ScamReportRepository scamReportRepository;

    @Autowired
    private ReportEvidenceRepository reportEvidenceRepository;

    @Autowired
    private AuditLogRepository auditLogRepository;

    @Autowired
    private RateLimitLogRepository rateLimitLogRepository;

    @Autowired
    private ScamReportService scamReportService;

    @Autowired
    private ReportEvidenceService reportEvidenceService;

    @Autowired
    private RateLimitService rateLimitService;

    @Autowired
    private CustomUserDetailsService customUserDetailsService;

    @Autowired
    private PasswordEncoder passwordEncoder;

    private MockMvc mockMvc;

    @BeforeEach
    void setUpMockMvc() {
        this.mockMvc = MockMvcBuilders.webAppContextSetup(webApplicationContext)
                .apply(springSecurity())
                .build();
    }

    @Test
    void registrationCreatesInactiveUserSendsOtpAndLogsAuditEvent() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String username = "reporter_" + suffix;
        String email = username + "@example.com";
        String rawPassword = "StrongPassword#2026";

        UserResponse created = authService.register(
                new RegisterRequest(username, email, rawPassword),
                RequestMetadata.of("127.0.0.1", "JUnit-Test-Agent")
        );

        assertEquals(Role.USER, created.role());
        assertFalse(created.isActive());

        User persisted = userRepository.findById(created.id()).orElseThrow();
        assertNotEquals(rawPassword, persisted.getPasswordHash());
        assertTrue(persisted.getPasswordHash().startsWith("$2"));
        assertTrue(passwordEncoder.matches(rawPassword, persisted.getPasswordHash()));

        // Verify email with 6-digit OTP was dispatched via JavaMailSender
        ArgumentCaptor<SimpleMailMessage> mailCaptor = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(javaMailSender, atLeastOnce()).send(mailCaptor.capture());
        String otp = extractOtp(mailCaptor.getValue().getText());
        assertNotNull(otp);

        // Unverified user must be blocked from authentication
        assertThrows(DisabledException.class, () -> customUserDetailsService.loadUserByUsername(username));

        List<AuditLog> logs = auditLogRepository.findByActorUserIdOrderByCreatedAtDesc(persisted.getId());
        assertFalse(logs.isEmpty());
        assertEquals("USER_REGISTERED_PENDING_VERIFICATION", logs.get(0).getAction());
    }

    @Test
    void emailVerificationOtpRejectsWrongAttemptsAndActivatesOnValidCode() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String username = "verifyuser_" + suffix;
        String email = username + "@example.com";
        String password = "MyHttpPassword#99";

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username + "\",\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username").value(username))
                .andExpect(jsonPath("$.isActive").value(false))
                .andExpect(jsonPath("$.passwordHash").doesNotExist());

        ArgumentCaptor<SimpleMailMessage> mailCaptor = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(javaMailSender, atLeastOnce()).send(mailCaptor.capture());
        String initialOtp = extractOtp(mailCaptor.getValue().getText());

        User registered = userRepository.findByEmail(email).orElseThrow();

        // Wrong OTP must fail and not activate the account
        assertEquals(
                EmailVerificationService.VerificationOutcome.INVALID,
                emailVerificationService.verifyCode(registered, "000000".equals(initialOtp) ? "111111" : "000000")
        );

        // Resend verification issues a fresh OTP and logs resend action
        mockMvc.perform(post("/api/auth/resend-verification")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\"}"))
                .andExpect(status().isOk());

        verify(javaMailSender, atLeastOnce()).send(mailCaptor.capture());
        String refreshedOtp = extractOtp(mailCaptor.getValue().getText());

        // Verify email via HTTP endpoint activates is_active = true
        mockMvc.perform(post("/api/auth/verify-email")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"code\":\"" + refreshedOtp + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Email verified successfully. Your account is now active."));

        User verifiedUser = userRepository.findById(registered.getId()).orElseThrow();
        assertTrue(verifiedUser.getIsActive());

        // Now login succeeds cleanly without leaking passwordHash
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticated").value(true))
                .andExpect(jsonPath("$.user.username").value(username))
                .andExpect(jsonPath("$.user.isActive").value(true))
                .andExpect(jsonPath("$.user.passwordHash").doesNotExist());
    }

    @Test
    void userDetailsServiceMapsRolesAndBlocksInactiveUsers() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        User analyst = new User();
        analyst.setUsername("analyst_" + suffix);
        analyst.setEmail("analyst_" + suffix + "@example.com");
        analyst.setPasswordHash(passwordEncoder.encode("AnalystPass#123"));
        analyst.setRole(Role.ANALYST);
        analyst.setIsActive(true);
        userRepository.save(analyst);

        CustomUserDetails loaded = (CustomUserDetails) customUserDetailsService.loadUserByUsername(analyst.getUsername());
        assertTrue(loaded.getAuthorities().stream().anyMatch(a -> a.getAuthority().equals("ROLE_ANALYST")));
        assertTrue(loaded.isEnabled());

        userRepository.updateActiveStatus(analyst.getId(), false);
        assertThrows(DisabledException.class, () -> customUserDetailsService.loadUserByUsername(analyst.getUsername()));
    }

    @Test
    void sensitiveFieldsAreEncryptedAtRestAndOnlyDecryptedForAuthorizedCallers() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        User reporter = createUser("user1_" + suffix, Role.USER);
        User otherUser = createUser("user2_" + suffix, Role.USER);
        User analyst = createUser("analyst_" + suffix, Role.ANALYST);

        String plainIban = "SA4420000001234567891234";
        String plainEvidence = "https://malicious-phish.test/invoice/9981";
        RequestMetadata meta = RequestMetadata.of("10.0.0.5", "TestClient/1.0");

        ReportResponse createdReport = scamReportService.createReport(
                new CreateReportRequest("PHISHING", plainIban, "Fake bank SMS requesting transfer"),
                reporter.getId(),
                meta
        );
        assertEquals(plainIban, createdReport.contactOrIban());
        assertTrue(createdReport.contactDecrypted());

        ScamReport rawReport = scamReportRepository.findById(createdReport.id()).orElseThrow();
        assertNotEquals(plainIban, rawReport.getEncryptedContactOrIban());

        CustomUserDetails reporterPrincipal = new CustomUserDetails(reporter);
        CustomUserDetails otherPrincipal = new CustomUserDetails(otherUser);
        CustomUserDetails analystPrincipal = new CustomUserDetails(analyst);

        EvidenceResponse createdEvidence = reportEvidenceService.addEvidence(
                createdReport.id(),
                new AddEvidenceRequest("URL", plainEvidence),
                reporterPrincipal,
                meta
        );
        assertEquals(plainEvidence, createdEvidence.valueOrPath());

        ReportEvidence rawEvidence = reportEvidenceRepository.findByReportIdOrderByUploadedAtAsc(createdReport.id()).get(0);
        assertNotEquals(plainEvidence, rawEvidence.getEncryptedValueOrPath());

        assertThrows(AccessDeniedException.class,
                () -> scamReportService.getReportById(createdReport.id(), otherPrincipal));
        assertThrows(AccessDeniedException.class,
                () -> reportEvidenceService.getEvidencesForReport(createdReport.id(), otherPrincipal));

        ReportResponse analystView = scamReportService.getReportById(createdReport.id(), analystPrincipal);
        assertEquals(plainIban, analystView.contactOrIban());
        assertEquals(plainEvidence, reportEvidenceService.getEvidencesForReport(createdReport.id(), analystPrincipal).get(0).valueOrPath());

        ReportResponse verified = scamReportService.updateReportStatus(
                createdReport.id(), ReportStatus.VERIFIED, analyst.getId(), meta);
        assertEquals(ReportStatus.VERIFIED, verified.status());
        assertEquals(analyst.getId(), verified.reviewedById());

        ReportResponse publicEntry = scamReportService.getVerifiedPublicReports().stream()
                .filter(r -> r.id().equals(createdReport.id()))
                .findFirst()
                .orElseThrow();
        assertFalse(publicEntry.contactDecrypted());
        assertNotEquals(plainIban, publicEntry.contactOrIban());
    }

    @Test
    void rbacEnforcedAcrossEndpointsAndAdminLogicalDeactivationWorksWithoutDelete() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        User normalUser = createUser("rbac_user_" + suffix, Role.USER);
        User analystUser = createUser("rbac_analyst_" + suffix, Role.ANALYST);
        User adminUser = createUser("rbac_admin_" + suffix, Role.ADMIN);

        CustomUserDetails userPrincipal = new CustomUserDetails(normalUser);
        CustomUserDetails analystPrincipal = new CustomUserDetails(analystUser);
        CustomUserDetails adminPrincipal = new CustomUserDetails(adminUser);

        mockMvc.perform(get("/api/reports/my"))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/reports/verified"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/reports").with(user(userPrincipal)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/admin/users").with(user(userPrincipal)))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/reports").with(user(analystPrincipal)))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/admin/users").with(user(analystPrincipal)))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/admin/users").with(user(adminPrincipal)))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/admin/audit-logs").with(user(adminPrincipal)))
                .andExpect(status().isOk());
        mockMvc.perform(patch("/api/admin/users/{id}/status", normalUser.getId())
                        .with(user(adminPrincipal))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"isActive\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.isActive").value(false));

        User reloaded = userRepository.findById(normalUser.getId()).orElseThrow();
        assertFalse(reloaded.getIsActive());
    }

    @Test
    void parameterizedQueriesRejectSqlInjectionPayloadsSafely() {
        assertTrue(userRepository.findByUsernameOrEmail("' OR '1'='1").isEmpty());
    }

    @Test
    void rateLimiterTracksCountsAndBlocksExceededClients() {
        String key = "ip:test-" + UUID.randomUUID();
        String endpoint = "POST /api/auth/verify-email";

        rateLimitService.checkAndConsume(key, endpoint, 2, 60, 120);
        rateLimitService.checkAndConsume(key, endpoint, 2, 60, 120);

        assertThrows(RateLimitExceededException.class,
                () -> rateLimitService.checkAndConsume(key, endpoint, 2, 60, 120));

        RateLimitLog logEntry = rateLimitLogRepository.findLatestByClientKeyAndEndpoint(key, endpoint).orElseThrow();
        assertEquals(3, logEntry.getRequestCount());
        assertNotNull(logEntry.getBlockedUntil());

        assertThrows(RateLimitExceededException.class,
                () -> rateLimitService.checkAndConsume(key, endpoint, 2, 60, 120));
    }

    private User createUser(String username, Role role) {
        User user = new User();
        user.setUsername(username);
        user.setEmail(username + "@example.com");
        user.setPasswordHash(passwordEncoder.encode("SecurePass#123"));
        user.setRole(role);
        user.setIsActive(true);
        return userRepository.save(user);
    }

    private String extractOtp(String body) {
        Matcher matcher = OTP_PATTERN.matcher(body);
        assertTrue(matcher.find(), "Expected 6-digit OTP in email body");
        return matcher.group(1);
    }
}
