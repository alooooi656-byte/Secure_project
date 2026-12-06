package com.scamalerts.scam_alerts_web.dto;

import com.scamalerts.scam_alerts_web.entity.ReportStatus;

public record UpdateReportStatusRequest(
        ReportStatus status
) {
}
