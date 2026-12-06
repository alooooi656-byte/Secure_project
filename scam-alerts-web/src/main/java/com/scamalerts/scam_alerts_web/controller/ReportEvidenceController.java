package com.scamalerts.scam_alerts_web.controller;

import com.scamalerts.scam_alerts_web.dto.AddEvidenceRequest;
import com.scamalerts.scam_alerts_web.dto.EvidenceResponse;
import com.scamalerts.scam_alerts_web.security.CustomUserDetails;
import com.scamalerts.scam_alerts_web.security.RequestMetadata;
import com.scamalerts.scam_alerts_web.service.ReportEvidenceService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * REST endpoints for attaching and retrieving fraud report evidences.
 */
@RestController
@RequestMapping("/api/reports/{reportId}/evidences")
public class ReportEvidenceController {

    private final ReportEvidenceService reportEvidenceService;

    public ReportEvidenceController(ReportEvidenceService reportEvidenceService) {
        this.reportEvidenceService = reportEvidenceService;
    }

    @PostMapping
    @PreAuthorize("hasAnyRole('USER', 'ANALYST', 'ADMIN')")
    public ResponseEntity<EvidenceResponse> addEvidence(@PathVariable Long reportId,
                                                        @RequestBody AddEvidenceRequest request,
                                                        @AuthenticationPrincipal CustomUserDetails principal,
                                                        HttpServletRequest httpRequest) {
        EvidenceResponse created = reportEvidenceService.addEvidence(
                reportId,
                request,
                principal,
                RequestMetadata.from(httpRequest)
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping
    @PreAuthorize("hasAnyRole('USER', 'ANALYST', 'ADMIN')")
    public ResponseEntity<List<EvidenceResponse>> getEvidences(@PathVariable Long reportId,
                                                               @AuthenticationPrincipal CustomUserDetails principal) {
        return ResponseEntity.ok(reportEvidenceService.getEvidencesForReport(reportId, principal));
    }
}
