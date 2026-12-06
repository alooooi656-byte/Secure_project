package com.scamalerts.scam_alerts_web.controller;

import com.scamalerts.scam_alerts_web.dto.AuthResponse;
import com.scamalerts.scam_alerts_web.dto.LoginRequest;
import com.scamalerts.scam_alerts_web.dto.MessageResponse;
import com.scamalerts.scam_alerts_web.dto.RegisterRequest;
import com.scamalerts.scam_alerts_web.dto.ResendVerificationRequest;
import com.scamalerts.scam_alerts_web.dto.UserResponse;
import com.scamalerts.scam_alerts_web.dto.VerifyEmailRequest;
import com.scamalerts.scam_alerts_web.security.CustomUserDetails;
import com.scamalerts.scam_alerts_web.security.RequestMetadata;
import com.scamalerts.scam_alerts_web.service.AuthService;
import com.scamalerts.scam_alerts_web.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * REST endpoints for user registration, email OTP verification, login, and profile retrieval.
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;
    private final UserService userService;

    public AuthController(AuthService authService, UserService userService) {
        this.authService = authService;
        this.userService = userService;
    }

    @PostMapping("/register")
    public ResponseEntity<UserResponse> register(@RequestBody RegisterRequest request,
                                                 HttpServletRequest httpRequest) {
        UserResponse created = authService.register(request, RequestMetadata.from(httpRequest));
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @PostMapping("/verify-email")
    public ResponseEntity<MessageResponse> verifyEmail(@RequestBody VerifyEmailRequest request,
                                                       HttpServletRequest httpRequest) {
        return ResponseEntity.ok(authService.verifyEmail(request, RequestMetadata.from(httpRequest)));
    }

    @PostMapping("/resend-verification")
    public ResponseEntity<MessageResponse> resendVerification(@RequestBody ResendVerificationRequest request,
                                                              HttpServletRequest httpRequest) {
        return ResponseEntity.ok(authService.resendVerificationCode(request, RequestMetadata.from(httpRequest)));
    }

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@RequestBody LoginRequest request,
                                              HttpServletRequest httpRequest,
                                              HttpServletResponse httpResponse) {
        AuthResponse response = authService.login(request, httpRequest, httpResponse);
        return ResponseEntity.ok(response);
    }

    @GetMapping("/me")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<UserResponse> currentUser(@AuthenticationPrincipal CustomUserDetails principal) {
        return ResponseEntity.ok(userService.getUserProfile(principal.getUserId()));
    }
}
