package com.scamalerts.scam_alerts_web.service;

import com.scamalerts.scam_alerts_web.dto.AddEvidenceRequest;
import com.scamalerts.scam_alerts_web.dto.EvidenceResponse;
import com.scamalerts.scam_alerts_web.entity.ReportEvidence;
import com.scamalerts.scam_alerts_web.entity.Role;
import com.scamalerts.scam_alerts_web.entity.ScamReport;
import com.scamalerts.scam_alerts_web.exception.ResourceNotFoundException;
import com.scamalerts.scam_alerts_web.repository.ReportEvidenceRepository;
import com.scamalerts.scam_alerts_web.repository.ScamReportRepository;
import com.scamalerts.scam_alerts_web.security.AesEncryptionUtil;
import com.scamalerts.scam_alerts_web.security.CustomUserDetails;
import com.scamalerts.scam_alerts_web.security.RequestMetadata;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * Service handling fraud report evidence persistence with application-layer AES-GCM encryption.
 */
@Service
public class ReportEvidenceService {

    private final ReportEvidenceRepository reportEvidenceRepository;
    private final ScamReportRepository scamReportRepository;
    private final AesEncryptionUtil aesEncryptionUtil;
    private final AuditLogService auditLogService;

    public ReportEvidenceService(ReportEvidenceRepository reportEvidenceRepository,
                                 ScamReportRepository scamReportRepository,
                                 AesEncryptionUtil aesEncryptionUtil,
                                 AuditLogService auditLogService) {
        this.reportEvidenceRepository = reportEvidenceRepository;
        this.scamReportRepository = scamReportRepository;
        this.aesEncryptionUtil = aesEncryptionUtil;
        this.auditLogService = auditLogService;
    }

    @Transactional
    public EvidenceResponse addEvidence(Long reportId,
                                        AddEvidenceRequest request,
                                        CustomUserDetails currentUser,
                                        RequestMetadata metadata) {
        validateRequest(request);

        ScamReport report = scamReportRepository.findDetailedById(reportId)
                .orElseThrow(() -> new ResourceNotFoundException("Scam report not found: " + reportId));

        if (!isAuthorized(report, currentUser)) {
            throw new AccessDeniedException("You are not authorized to add evidence to this report.");
        }

        // تشفير قيمة الدليل أو مسار الملف الحساس في طبقة التطبيق عبر AES-GCM قبل تخزينه في جدول report_evidences
        String encryptedValue = aesEncryptionUtil.encrypt(request.valueOrPath().trim());
        if (encryptedValue.length() > 512) {
            throw new IllegalArgumentException("Encrypted evidence payload exceeds maximum supported length.");
        }

        ReportEvidence evidence = new ReportEvidence();
        evidence.setReport(report);
        evidence.setEvidenceType(request.evidenceType().trim());
        evidence.setEncryptedValueOrPath(encryptedValue);

        ReportEvidence saved = reportEvidenceRepository.save(evidence);

        auditLogService.recordAction(
                currentUser.getUserId(),
                "EVIDENCE_ADDED",
                "report_evidences",
                String.valueOf(saved.getId()),
                metadata
        );

        return toDecryptedResponse(saved);
    }

    @Transactional(readOnly = true)
    public List<EvidenceResponse> getEvidencesForReport(Long reportId, CustomUserDetails currentUser) {
        ScamReport report = scamReportRepository.findDetailedById(reportId)
                .orElseThrow(() -> new ResourceNotFoundException("Scam report not found: " + reportId));

        if (!isAuthorized(report, currentUser)) {
            throw new AccessDeniedException("You are not authorized to view evidences for this report.");
        }

        return reportEvidenceRepository.findByReportIdOrderByUploadedAtAsc(reportId)
                .stream()
                .map(this::toDecryptedResponse)
                .toList();
    }

    private boolean isAuthorized(ScamReport report, CustomUserDetails currentUser) {
        if (currentUser == null) {
            return false;
        }
        if (currentUser.getRole() == Role.ADMIN || currentUser.getRole() == Role.ANALYST) {
            return true;
        }
        return report.getReporter() != null && report.getReporter().getId().equals(currentUser.getUserId());
    }

    private EvidenceResponse toDecryptedResponse(ReportEvidence evidence) {
        // فك تشفير قيمة الدليل أو مساره في طبقة التطبيق فقط بعد التحقق من صلاحية المستخدم (صاحب البلاغ أو المحلل أو المدير)
        String decryptedValue = aesEncryptionUtil.decrypt(evidence.getEncryptedValueOrPath());

        return new EvidenceResponse(
                evidence.getId(),
                evidence.getReport().getId(),
                evidence.getEvidenceType(),
                decryptedValue,
                true,
                evidence.getUploadedAt()
        );
    }

    private void validateRequest(AddEvidenceRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("Evidence payload is required.");
        }
        if (request.evidenceType() == null || request.evidenceType().isBlank()
                || request.evidenceType().trim().length() > 50) {
            throw new IllegalArgumentException("evidenceType is required and must be at most 50 characters.");
        }
        if (request.valueOrPath() == null || request.valueOrPath().isBlank()
                || request.valueOrPath().trim().length() > 300) {
            throw new IllegalArgumentException("valueOrPath is required and must be at most 300 characters.");
        }
    }
}
