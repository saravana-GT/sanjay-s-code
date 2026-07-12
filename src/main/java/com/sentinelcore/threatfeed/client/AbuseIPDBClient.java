package com.sentinelcore.threatfeed.client;

import com.sentinelcore.threatfeed.config.AbuseIPDBConfig;
import com.sentinelcore.threatfeed.dto.AbuseIPDBDataDTO;
import com.sentinelcore.threatfeed.dto.AbuseIPDBResponseDTO;
import com.sentinelcore.threatfeed.exception.ThreatIntelligenceException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientRequestException;
import org.springframework.web.reactive.function.client.WebClientResponseException;

@Component
public class AbuseIPDBClient {

    private static final Logger log = LoggerFactory.getLogger(AbuseIPDBClient.class);

    private final WebClient webClient;
    private final AbuseIPDBConfig config;

    public AbuseIPDBClient(WebClient webClient, AbuseIPDBConfig config) {
        this.webClient = webClient;
        this.config = config;
    }

    public AbuseIPDBDataDTO checkIp(String ip) {
        log.info("Initiating AbuseIPDB lookup for IP: {}", ip);

        try {
            AbuseIPDBResponseDTO response = webClient.get()
                    .uri(config.getBaseUrl() + "/check?ipAddress={ip}&maxAgeInDays=90&verbose", ip)
                    .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE)
                    .header("Key", config.getApiKey())
                    .retrieve()
                    .onStatus(status -> status == HttpStatus.UNAUTHORIZED,
                            r -> r.bodyToMono(String.class).map(body -> {
                                log.error("AbuseIPDB returned 401 Unauthorized — API key is invalid");
                                return new ThreatIntelligenceException("ERROR: AbuseIPDB API key is invalid.");
                            }))
                    .onStatus(status -> status == HttpStatus.FORBIDDEN,
                            r -> r.bodyToMono(String.class).map(body -> {
                                log.error("AbuseIPDB returned 403 Forbidden");
                                return new ThreatIntelligenceException("ERROR: Access to AbuseIPDB is forbidden.");
                            }))
                    .onStatus(status -> status == HttpStatus.TOO_MANY_REQUESTS,
                            r -> r.bodyToMono(String.class).map(body -> {
                                log.error("AbuseIPDB returned 429 Too Many Requests");
                                return new ThreatIntelligenceException("ERROR: AbuseIPDB API rate limit exceeded. Please try again later.");
                            }))
                    .onStatus(status -> status.is5xxServerError(),
                            r -> r.bodyToMono(String.class).map(body -> {
                                log.error("AbuseIPDB returned a 5xx server error");
                                return new ThreatIntelligenceException("ERROR: AbuseIPDB service is temporarily unavailable.");
                            }))
                    .bodyToMono(AbuseIPDBResponseDTO.class)
                    .block();

            if (response == null || response.getData() == null) {
                log.error("AbuseIPDB returned empty response for IP: {}", ip);
                throw new ThreatIntelligenceException("ERROR: No data received from AbuseIPDB for IP: " + ip);
            }

            log.info("AbuseIPDB response received for IP: {} — score={}, reports={}",
                    ip, response.getData().getAbuseConfidenceScore(), response.getData().getTotalReports());
            return response.getData();

        } catch (ThreatIntelligenceException e) {
            throw e;
        } catch (WebClientRequestException e) {
            log.error("Network error contacting AbuseIPDB for IP {}: {}", ip, e.getMessage());
            throw new ThreatIntelligenceException("ERROR: Unable to connect to AbuseIPDB. Check your network connection.");
        } catch (WebClientResponseException e) {
            log.error("AbuseIPDB HTTP error {} for IP {}: {}", e.getStatusCode(), ip, e.getMessage());
            throw new ThreatIntelligenceException("ERROR: AbuseIPDB returned HTTP " + e.getStatusCode().value());
        } catch (Exception e) {
            log.error("Unexpected error during AbuseIPDB lookup for IP {}: {}", ip, e.getMessage());
            throw new ThreatIntelligenceException("ERROR: Unexpected failure during threat lookup. Please try again.");
        }
    }
}
