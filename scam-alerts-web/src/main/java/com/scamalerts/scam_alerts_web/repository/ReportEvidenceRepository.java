package com.scamalerts.scam_alerts_web.repository;

import com.scamalerts.scam_alerts_web.entity.ReportEvidence;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;

/**
 * Parameterized Spring Data JPA repository for {@link ReportEvidence}.
 */
@Repository
public interface ReportEvidenceRepository extends JpaRepository<ReportEvidence, Long> {

    @Query("SELECT e FROM ReportEvidence e WHERE e.report.id = :reportId ORDER BY e.uploadedAt ASC")
    List<ReportEvidence> findByReportIdOrderByUploadedAtAsc(@Param("reportId") Long reportId);

    @Query("SELECT e FROM ReportEvidence e WHERE e.report.id = :reportId AND e.evidenceType = :evidenceType ORDER BY e.uploadedAt ASC")
    List<ReportEvidence> findByReportIdAndEvidenceType(@Param("reportId") Long reportId,
                                                       @Param("evidenceType") String evidenceType);
}
