package com.sentinelcore.threatfeed.service;

import com.sentinelcore.threatfeed.client.AbuseIPDBClient;
import com.sentinelcore.threatfeed.dto.AbuseIPDBDataDTO;
import com.sentinelcore.threatfeed.dto.ThreatIntelligenceReport;
import com.sentinelcore.threatfeed.enums.ThreatLevel;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.net.InetAddress;
import java.net.UnknownHostException;

@Service
public class ThreatIntelligenceService {

    private static final Logger log = LoggerFactory.getLogger(ThreatIntelligenceService.class);

    private final AbuseIPDBClient abuseIPDBClient;

    public ThreatIntelligenceService(AbuseIPDBClient abuseIPDBClient) {
        this.abuseIPDBClient = abuseIPDBClient;
    }

    public ThreatIntelligenceReport lookup(String ip) {
        if (!isValidIp(ip)) {
            throw new IllegalArgumentException(
                "Invalid IP address. Please enter a valid IPv4 or IPv6 address.");
        }

        log.info("Starting threat intelligence lookup for IP: {}", ip);
        AbuseIPDBDataDTO data = abuseIPDBClient.checkIp(ip);

        int score = data.getAbuseConfidenceScore() != null ? data.getAbuseConfidenceScore() : 0;
        ThreatLevel threatLevel = ThreatLevel.fromScore(score);

        return ThreatIntelligenceReport.builder()
                .ipAddress(orNA(data.getIpAddress()))
                .isPublic(boolToYesNo(data.getIsPublic()))
                .ipVersion(data.getIpVersion() != null ? "IPv" + data.getIpVersion() : "N/A")
                .isWhitelisted(boolToYesNo(data.getIsWhitelisted()))
                .abuseConfidenceScore(score + "%")
                .countryCode(orNA(data.getCountryCode()))
                .usageType(orNA(data.getUsageType()))
                .isp(orNA(data.getIsp()))
                .domain(orNA(data.getDomain()))
                .totalReports(data.getTotalReports() != null ? String.valueOf(data.getTotalReports()) : "0")
                .numDistinctUsers(data.getNumDistinctUsers() != null ? String.valueOf(data.getNumDistinctUsers()) : "0")
                .lastReportedAt(orNA(data.getLastReportedAt()))
                .threatLevel(threatLevel)
                .build();
    }

    private boolean isValidIp(String ip) {
        if (ip == null || ip.isBlank()) return false;
        try {
            InetAddress address = InetAddress.getByName(ip);
            return address.getHostAddress().equals(ip);
        } catch (UnknownHostException e) {
            return false;
        }
    }

    private String orNA(String value) {
        return (value != null && !value.isBlank()) ? value : "N/A";
    }

    private String boolToYesNo(Boolean value) {
        if (value == null) return "N/A";
        return value ? "Yes" : "No";
    }
}
