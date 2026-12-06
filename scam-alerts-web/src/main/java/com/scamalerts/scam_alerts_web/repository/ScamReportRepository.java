package com.scamalerts.scam_alerts_web.repository;

import com.scamalerts.scam_alerts_web.entity.ReportStatus;
import com.scamalerts.scam_alerts_web.entity.ScamReport;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Parameterized Spring Data JPA repository for {@link ScamReport}.
 * Relies on logical status transitions rather than physical DELETE operations.
 */
@Repository
public interface ScamReportRepository extends JpaRepository<ScamReport, Long> {

    @Query("SELECT r FROM ScamReport r JOIN FETCH r.reporter LEFT JOIN FETCH r.reviewedBy WHERE r.id = :reportId")
    Optional<ScamReport> findDetailedById(@Param("reportId") Long reportId);

    @Query("SELECT r FROM ScamReport r JOIN FETCH r.reporter LEFT JOIN FETCH r.reviewedBy ORDER BY r.createdAt DESC")
    List<ScamReport> findAllDetailedOrderByCreatedAtDesc();

    @Query("SELECT r FROM ScamReport r JOIN FETCH r.reporter LEFT JOIN FETCH r.reviewedBy WHERE r.status = :status ORDER BY r.createdAt DESC")
    List<ScamReport> findDetailedByStatus(@Param("status") ReportStatus status);

    @Query("SELECT r FROM ScamReport r JOIN FETCH r.reporter LEFT JOIN FETCH r.reviewedBy WHERE r.reporter.id = :reporterId ORDER BY r.createdAt DESC")
    List<ScamReport> findDetailedByReporterId(@Param("reporterId") Long reporterId);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE ScamReport r SET r.status = :status, r.reviewedBy.id = :reviewerId, r.updatedAt = :updatedAt WHERE r.id = :reportId")
    int updateStatusAndReviewer(@Param("reportId") Long reportId,
                                @Param("status") ReportStatus status,
                                @Param("reviewerId") Long reviewerId,
                                @Param("updatedAt") Instant updatedAt);
}
