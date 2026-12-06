package com.scamalerts.scam_alerts_web.service;

import com.scamalerts.scam_alerts_web.dto.CreateReportRequest;
import com.scamalerts.scam_alerts_web.dto.ReportResponse;
import com.scamalerts.scam_alerts_web.entity.ReportStatus;
import com.scamalerts.scam_alerts_web.entity.Role;
import com.scamalerts.scam_alerts_web.entity.ScamReport;
import com.scamalerts.scam_alerts_web.entity.User;
import com.scamalerts.scam_alerts_web.exception.ResourceNotFoundException;
import com.scamalerts.scam_alerts_web.repository.ScamReportRepository;
import com.scamalerts.scam_alerts_web.repository.UserRepository;
import com.scamalerts.scam_alerts_web.security.AesEncryptionUtil;
import com.scamalerts.scam_alerts_web.security.CustomUserDetails;
import com.scamalerts.scam_alerts_web.security.RequestMetadata;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * Business service for fraud reports. Performs AES-GCM encryption/decryption in the Java application layer.
 */
@Service
public class ScamReportService {

    private static final String REDACTED_CONTACT = "[ENCRYPTED / RESTRICTED]";

    private final ScamReportRepository scamReportRepository;
    private final UserRepository userRepository;
    private final AesEncryptionUtil aesEncryptionUtil;
    private final AuditLogService auditLogService;

    public ScamReportService(ScamReportRepository scamReportRepository,
                             UserRepository userRepository,
                             AesEncryptionUtil aesEncryptionUtil,
                             AuditLogService auditLogService) {
        this.scamReportRepository = scamReportRepository;
        this.userRepository = userRepository;
        this.aesEncryptionUtil = aesEncryptionUtil;
        this.auditLogService = auditLogService;
    }

    @Transactional
    public ReportResponse createReport(CreateReportRequest request,
                                       Long reporterId,
                                       RequestMetadata metadata) {
        validateCreateRequest(request);

        User reporter = userRepository.findById(reporterId)
                .orElseThrow(() -> new ResourceNotFoundException("Reporter user not found: " + reporterId));

        // تشفير بيانات الاتصال أو رقم الآيبان (IBAN) الحساسة في طبقة التطبيق باستخدام AES-GCM قبل الحفظ في قاعدة البيانات لحمايتها في حال تسرب القاعدة
        String encryptedContact = aesEncryptionUtil.encrypt(request.contactOrIban().trim());
        if (encryptedContact.length() > 512) {
            throw new IllegalArgumentException("Encrypted contact/IBAN exceeds maximum supported length.");
        }

        ScamReport report = new ScamReport();
        report.setReporter(reporter);
        report.setScamType(request.scamType().trim());
        report.setEncryptedContactOrIban(encryptedContact);
        report.setDescription(request.description().trim());
        report.setStatus(ReportStatus.PENDING);

        ScamReport saved = scamReportRepository.save(report);

        auditLogService.recordAction(
                reporterId,
                "REPORT_CREATED",
                "scam_reports",
                String.valueOf(saved.getId()),
                metadata
        );

        return toResponse(saved, true);
    }

    @Transactional(readOnly = true)
    public ReportResponse getReportById(Long reportId, CustomUserDetails currentUser) {
        ScamReport report = scamReportRepository.findDetailedById(reportId)
                .orElseThrow(() -> new ResourceNotFoundException("Scam report not found: " + reportId));

        boolean authorized = isAuthorizedForSensitiveFields(report, currentUser);
        if (!authorized) {
            throw new AccessDeniedException("You are not authorized to view this scam report.");
        }

        return toResponse(report, true);
    }

    @Transactional(readOnly = true)
    public List<ReportResponse> getMyReports(Long reporterId) {
        return scamReportRepository.findDetailedByReporterId(reporterId)
                .stream()
                .map(report -> toResponse(report, true))
                .toList();
    }

    @Transactional(readOnly = true)
    public List<ReportResponse> getAllReports(ReportStatus statusFilter) {
        List<ScamReport> reports = statusFilter != null
                ? scamReportRepository.findDetailedByStatus(statusFilter)
                : scamReportRepository.findAllDetailedOrderByCreatedAtDesc();

        return reports.stream()
                .map(report -> toResponse(report, true))
                .toList();
    }

    @Transactional(readOnly = true)
    public List<ReportResponse> getVerifiedPublicReports() {
        return scamReportRepository.findDetailedByStatus(ReportStatus.VERIFIED)
                .stream()
                .map(report -> toResponse(report, false))
                .toList();
    }

    @Transactional
    public ReportResponse updateReportStatus(Long reportId,
                                             ReportStatus newStatus,
                                             Long reviewerId,
                                             RequestMetadata metadata) {
        if (newStatus == null) {
            throw new IllegalArgumentException("status must not be null.");
        }

        ScamReport report = scamReportRepository.findDetailedById(reportId)
                .orElseThrow(() -> new ResourceNotFoundException("Scam report not found: " + reportId));
        User reviewer = userRepository.findById(reviewerId)
                .orElseThrow(() -> new ResourceNotFoundException("Reviewer user not found: " + reviewerId));

        report.setStatus(newStatus);
        report.setReviewedBy(reviewer);
        ScamReport updated = scamReportRepository.save(report);

        auditLogService.recordAction(
                reviewerId,
                "REPORT_STATUS_UPDATED_" + newStatus.name(),
                "scam_reports",
                String.valueOf(updated.getId()),
                metadata
        );

        return toResponse(updated, true);
    }

    private boolean isAuthorizedForSensitiveFields(ScamReport report, CustomUserDetails currentUser) {
        if (currentUser == null) {
            return false;
        }
        if (currentUser.getRole() == Role.ADMIN || currentUser.getRole() == Role.ANALYST) {
            return true;
        }
        return report.getReporter() != null && report.getReporter().getId().equals(currentUser.getUserId());
    }

    private ReportResponse toResponse(ScamReport report, boolean allowDecryption) {
        String contactValue = REDACTED_CONTACT;
        if (allowDecryption) {
            // فك تشفير بيانات الاتصال أو الآيبان في طبقة التطبيق فقط للمستخدمين المخوّلين (المحلل أو المدير أو صاحب البلاغ)
            contactValue = aesEncryptionUtil.decrypt(report.getEncryptedContactOrIban());
        }

        Long reviewerId = report.getReviewedBy() != null ? report.getReviewedBy().getId() : null;
        String reviewerUsername = report.getReviewedBy() != null ? report.getReviewedBy().getUsername() : null;

        return new ReportResponse(
                report.getId(),
                report.getReporter().getId(),
                report.getReporter().getUsername(),
                report.getScamType(),
                contactValue,
                allowDecryption,
                report.getDescription(),
                report.getStatus(),
                reviewerId,
                reviewerUsername,
                report.getCreatedAt(),
                report.getUpdatedAt()
        );
    }

    private void validateCreateRequest(CreateReportRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("Report payload is required.");
        }
        if (request.scamType() == null || request.scamType().isBlank() || request.scamType().trim().length() > 100) {
            throw new IllegalArgumentException("scamType is required and must be at most 100 characters.");
        }
        if (request.contactOrIban() == null || request.contactOrIban().isBlank()
                || request.contactOrIban().trim().length() > 300) {
            throw new IllegalArgumentException("contactOrIban is required and must be at most 300 characters.");
        }
        if (request.description() == null || request.description().isBlank()) {
            throw new IllegalArgumentException("description is required.");
        }
    }
}
