package com.sentinelcore.threatfeed.config;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;

@Configuration
public class AbuseIPDBConfig {

    private static final Logger log = LoggerFactory.getLogger(AbuseIPDBConfig.class);

    @Value("${abuseipdb.api.key}")
    private String apiKey;

    @Value("${abuseipdb.base-url}")
    private String baseUrl;

    @PostConstruct
    public void validate() {
        if (apiKey == null || apiKey.isBlank()) {
            throw new IllegalStateException(
                "STARTUP ERROR: AbuseIPDB API key is not configured. " +
                "Set the ABUSEIPDB_API_KEY environment variable or abuseipdb.api.key in application.properties."
            );
        }
        log.info("AbuseIPDB configuration loaded. Base URL: {}", baseUrl);
        log.info("AbuseIPDB API key configured: {}****", apiKey.substring(0, Math.min(6, apiKey.length())));
    }

    public String getApiKey() {
        return apiKey;
    }

    public String getBaseUrl() {
        return baseUrl;
    }
}
