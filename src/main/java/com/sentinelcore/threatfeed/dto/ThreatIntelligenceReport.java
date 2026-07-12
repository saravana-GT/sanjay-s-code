package com.sentinelcore.threatfeed.dto;

import com.sentinelcore.threatfeed.enums.ThreatLevel;
import lombok.Builder;
import lombok.Getter;

@Getter
@Builder
public class ThreatIntelligenceReport {

    private String ipAddress;
    private String isPublic;
    private String ipVersion;
    private String isWhitelisted;
    private String abuseConfidenceScore;
    private String countryCode;
    private String usageType;
    private String isp;
    private String domain;
    private String totalReports;
    private String numDistinctUsers;
    private String lastReportedAt;
    private ThreatLevel threatLevel;
}
