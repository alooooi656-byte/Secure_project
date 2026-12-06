package com.scamalerts.scam_alerts_web.service;

import com.scamalerts.scam_alerts_web.dto.AuthResponse;
import com.scamalerts.scam_alerts_web.dto.LoginRequest;
import com.scamalerts.scam_alerts_web.dto.MessageResponse;
import com.scamalerts.scam_alerts_web.dto.RegisterRequest;
import com.scamalerts.scam_alerts_web.dto.ResendVerificationRequest;
import com.scamalerts.scam_alerts_web.dto.UserResponse;
import com.scamalerts.scam_alerts_web.dto.VerifyEmailRequest;
import com.scamalerts.scam_alerts_web.entity.Role;
import com.scamalerts.scam_alerts_web.entity.User;
import com.scamalerts.scam_alerts_web.exception.DuplicateResourceException;
import com.scamalerts.scam_alerts_web.repository.UserRepository;
import com.scamalerts.scam_alerts_web.security.CustomUserDetails;
import com.scamalerts.scam_alerts_web.security.RequestMetadata;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Handles user registration, email OTP verification, and login authentication with BCrypt and audit logging.
 */
@Service
public class AuthService {

    private static final Pattern EMAIL_PATTERN =
            Pattern.compile("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$");

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditLogService auditLogService;
    private final SecurityContextRepository securityContextRepository;
    private final EmailVerificationService emailVerificationService;
    private final EmailService emailService;
    private final RateLimitService rateLimitService;

    public AuthService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       AuditLogService auditLogService,
                       SecurityContextRepository securityContextRepository,
                       EmailVerificationService emailVerificationService,
                       EmailService emailService,
                       RateLimitService rateLimitService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.auditLogService = auditLogService;
        this.securityContextRepository = securityContextRepository;
        this.emailVerificationService = emailVerificationService;
        this.emailService = emailService;
        this.rateLimitService = rateLimitService;
    }

    @Transactional
    public UserResponse register(RegisterRequest request, RequestMetadata metadata) {
        validateRegisterRequest(request);

        String username = request.username().trim();
        String email = request.email().trim().toLowerCase();

        if (userRepository.existsByUsername(username)) {
            throw new DuplicateResourceException("Username is already taken.");
        }
        if (userRepository.existsByEmail(email)) {
            throw new DuplicateResourceException("Email is already registered.");
        }

        User user = new User();
        user.setUsername(username);
        user.setEmail(email);

        // تجزئة كلمة المرور باستخدام BCrypt (دالة تجزئة تكيفية بطيئة مع ملح عشوائي مدمج) قبل التخزين لمنع حفظ كلمة المرور كنص صريح
        String hashedPassword = passwordEncoder.encode(request.password());
        user.setPasswordHash(hashedPassword);

        // تفعيل مبدأ أقل الصلاحيات: إنشاء الحساب غير مفعّل (is_active = false) حتى إتمام التحقق من البريد الإلكتروني
        user.setRole(Role.USER);
        user.setIsActive(Boolean.FALSE);

        User saved = userRepository.save(user);

        String otpCode = emailVerificationService.issueVerificationCode(saved);
        emailService.sendVerificationCode(
                saved.getEmail(),
                saved.getUsername(),
                otpCode,
                emailVerificationService.getOtpTtlMinutes()
        );

        auditLogService.recordAction(
                saved.getId(),
                "USER_REGISTERED_PENDING_VERIFICATION",
                "users",
                String.valueOf(saved.getId()),
                metadata
        );

        return UserResponse.from(saved);
    }

    @Transactional
    public MessageResponse verifyEmail(VerifyEmailRequest request, RequestMetadata metadata) {
        if (request == null || request.email() == null || request.email().isBlank()
                || request.code() == null || request.code().isBlank()) {
            throw new IllegalArgumentException("Email and verification code are required.");
        }

        String email = request.email().trim().toLowerCase();

        // تطبيق حد المعدل لكل حساب بريد إلكتروني لمنع هجمات التخمين العشوائي على رمز التحقق (OTP)
        rateLimitService.checkAndConsume("verify:" + email, "POST /api/auth/verify-email", 5, 300, 300);

        Optional<User> userOpt = userRepository.findByEmail(email);
        if (userOpt.isEmpty()) {
            auditLogService.recordSecurityEvent(null, "EMAIL_VERIFICATION_FAILED", "users", null, metadata);
            throw new IllegalArgumentException("Invalid or expired verification code.");
        }

        User user = userOpt.get();
        if (Boolean.TRUE.equals(user.getIsActive())) {
            return new MessageResponse("Account is already verified.");
        }

        EmailVerificationService.VerificationOutcome outcome =
                emailVerificationService.verifyCode(user, request.code());

        if (outcome != EmailVerificationService.VerificationOutcome.VALID) {
            String auditAction = outcome == EmailVerificationService.VerificationOutcome.LOCKED_OUT
                    ? "EMAIL_VERIFICATION_LOCKED_OUT"
                    : "EMAIL_VERIFICATION_FAILED";
            auditLogService.recordSecurityEvent(
                    user.getId(),
                    auditAction,
                    "users",
                    String.valueOf(user.getId()),
                    metadata
            );
            throw new IllegalArgumentException("Invalid or expired verification code.");
        }

        // تفعيل الحساب بعد نجاح التحقق عبر عملية UPDATE فقط على عمود is_active التزاماً بصلاحيات Sec_DEV
        userRepository.updateActiveStatus(user.getId(), true);

        auditLogService.recordAction(
                user.getId(),
                "EMAIL_VERIFIED",
                "users",
                String.valueOf(user.getId()),
                metadata
        );

        return new MessageResponse("Email verified successfully. Your account is now active.");
    }

    @Transactional
    public MessageResponse resendVerificationCode(ResendVerificationRequest request, RequestMetadata metadata) {
        if (request == null || request.email() == null || !EMAIL_PATTERN.matcher(request.email().trim()).matches()) {
            throw new IllegalArgumentException("A valid email address is required.");
        }

        String email = request.email().trim().toLowerCase();

        // تقييد عدد مرات إعادة إرسال رمز التحقق لمنع إغراق البريد الإلكتروني وإساءة الاستخدام
        rateLimitService.checkAndConsume("resend:" + email, "POST /api/auth/resend-verification", 3, 300, 300);

        userRepository.findByEmail(email)
                .filter(user -> !Boolean.TRUE.equals(user.getIsActive()))
                .ifPresent(user -> {
                    String otpCode = emailVerificationService.issueVerificationCode(user);
                    emailService.sendVerificationCode(
                            user.getEmail(),
                            user.getUsername(),
                            otpCode,
                            emailVerificationService.getOtpTtlMinutes()
                    );
                    auditLogService.recordAction(
                            user.getId(),
                            "EMAIL_VERIFICATION_RESENT",
                            "users",
                            String.valueOf(user.getId()),
                            metadata
                    );
                });

        return new MessageResponse("If the account exists and is unverified, a verification code has been sent.");
    }

    @Transactional
    public AuthResponse login(LoginRequest request,
                              HttpServletRequest httpRequest,
                              HttpServletResponse httpResponse) {
        RequestMetadata metadata = RequestMetadata.from(httpRequest);
        if (request == null || request.username() == null || request.username().isBlank()
                || request.password() == null || request.password().isBlank()) {
            auditLogService.recordSecurityEvent(null, "LOGIN_FAILED", "users", null, metadata);
            throw new BadCredentialsException("Username and password are required.");
        }

        String identifier = request.username().trim();
        Optional<User> userOpt = userRepository.findByUsernameOrEmail(identifier);

        if (userOpt.isEmpty()) {
            auditLogService.recordSecurityEvent(null, "LOGIN_FAILED", "users", null, metadata);
            throw new BadCredentialsException("Invalid username or password.");
        }

        User user = userOpt.get();

        // منع تسجيل الدخول لأي حساب غير مفعّل أو لم يُكمل التحقق من البريد الإلكتروني (is_active == false)
        if (!Boolean.TRUE.equals(user.getIsActive())) {
            auditLogService.recordSecurityEvent(
                    user.getId(),
                    "LOGIN_BLOCKED_INACTIVE",
                    "users",
                    String.valueOf(user.getId()),
                    metadata
            );
            throw new DisabledException("Account is not verified or has been deactivated.");
        }

        // التحقق من تطابق كلمة المرور المدخلة مع قيمة التجزئة المحفوظة عبر BCryptPasswordEncoder دون فك تشفيرها لأن BCrypt أحادي الاتجاه
        boolean passwordMatches = passwordEncoder.matches(request.password(), user.getPasswordHash());
        if (!passwordMatches) {
            auditLogService.recordSecurityEvent(
                    user.getId(),
                    "LOGIN_FAILED",
                    "users",
                    String.valueOf(user.getId()),
                    metadata
            );
            throw new BadCredentialsException("Invalid username or password.");
        }

        CustomUserDetails principal = new CustomUserDetails(user);
        Authentication authentication = new UsernamePasswordAuthenticationToken(
                principal,
                null,
                principal.getAuthorities()
        );

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);
        securityContextRepository.saveContext(context, httpRequest, httpResponse);

        auditLogService.recordAction(
                user.getId(),
                "LOGIN_SUCCESS",
                "users",
                String.valueOf(user.getId()),
                metadata
        );

        return new AuthResponse(true, "Login successful.", UserResponse.from(user));
    }

    private void validateRegisterRequest(RegisterRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("Registration payload is required.");
        }
        if (request.username() == null || request.username().isBlank() || request.username().trim().length() < 3) {
            throw new IllegalArgumentException("Username must be at least 3 characters.");
        }
        if (request.username().trim().length() > 100) {
            throw new IllegalArgumentException("Username must not exceed 100 characters.");
        }
        if (request.email() == null || !EMAIL_PATTERN.matcher(request.email().trim()).matches()
                || request.email().trim().length() > 150) {
            throw new IllegalArgumentException("A valid email address is required.");
        }
        if (request.password() == null || request.password().length() < 8 || request.password().length() > 128) {
            throw new IllegalArgumentException("Password must be between 8 and 128 characters.");
        }
    }
}
