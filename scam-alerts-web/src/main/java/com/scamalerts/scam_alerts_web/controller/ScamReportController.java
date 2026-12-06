package com.scamalerts.scam_alerts_web.controller;

import com.scamalerts.scam_alerts_web.dto.CreateReportRequest;
import com.scamalerts.scam_alerts_web.dto.ReportResponse;
import com.scamalerts.scam_alerts_web.dto.UpdateReportStatusRequest;
import com.scamalerts.scam_alerts_web.entity.ReportStatus;
import com.scamalerts.scam_alerts_web.security.CustomUserDetails;
import com.scamalerts.scam_alerts_web.security.RequestMetadata;
import com.scamalerts.scam_alerts_web.service.ScamReportService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * REST endpoints for submitting, viewing, and reviewing fraud reports.
 */
@RestController
@RequestMapping("/api/reports")
public class ScamReportController {

    private final ScamReportService scamReportService;

    public ScamReportController(ScamReportService scamReportService) {
        this.scamReportService = scamReportService;
    }

    @PostMapping
    @PreAuthorize("hasAnyRole('USER', 'ANALYST', 'ADMIN')")
    public ResponseEntity<ReportResponse> createReport(@RequestBody CreateReportRequest request,
                                                       @AuthenticationPrincipal CustomUserDetails principal,
                                                       HttpServletRequest httpRequest) {
        ReportResponse created = scamReportService.createReport(
                request,
                principal.getUserId(),
                RequestMetadata.from(httpRequest)
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping("/my")
    @PreAuthorize("hasAnyRole('USER', 'ANALYST', 'ADMIN')")
    public ResponseEntity<List<ReportResponse>> getMyReports(@AuthenticationPrincipal CustomUserDetails principal) {
        return ResponseEntity.ok(scamReportService.getMyReports(principal.getUserId()));
    }

    @GetMapping("/verified")
    public ResponseEntity<List<ReportResponse>> getVerifiedPublicReports() {
        return ResponseEntity.ok(scamReportService.getVerifiedPublicReports());
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAnyRole('USER', 'ANALYST', 'ADMIN')")
    public ResponseEntity<ReportResponse> getReportById(@PathVariable Long id,
                                                        @AuthenticationPrincipal CustomUserDetails principal) {
        return ResponseEntity.ok(scamReportService.getReportById(id, principal));
    }

    @GetMapping
    @PreAuthorize("hasAnyRole('ANALYST', 'ADMIN')")
    public ResponseEntity<List<ReportResponse>> getAllReports(
            @RequestParam(required = false) ReportStatus status) {
        return ResponseEntity.ok(scamReportService.getAllReports(status));
    }

    @PatchMapping("/{id}/status")
    @PreAuthorize("hasAnyRole('ANALYST', 'ADMIN')")
    public ResponseEntity<ReportResponse> updateReportStatus(@PathVariable Long id,
                                                             @RequestBody UpdateReportStatusRequest request,
                                                             @AuthenticationPrincipal CustomUserDetails principal,
                                                             HttpServletRequest httpRequest) {
        ReportStatus status = request != null ? request.status() : null;
        ReportResponse updated = scamReportService.updateReportStatus(
                id,
                status,
                principal.getUserId(),
                RequestMetadata.from(httpRequest)
        );
        return ResponseEntity.ok(updated);
    }
}
