package com.sentinelcore.threatfeed.cli;

import com.sentinelcore.threatfeed.dto.ThreatIntelligenceReport;
import com.sentinelcore.threatfeed.exception.ThreatIntelligenceException;
import com.sentinelcore.threatfeed.service.ThreatIntelligenceService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

import java.util.Scanner;

@Component
public class ThreatIntelligenceCLI implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(ThreatIntelligenceCLI.class);

    private final ThreatIntelligenceService threatIntelligenceService;

    public ThreatIntelligenceCLI(ThreatIntelligenceService threatIntelligenceService) {
        this.threatIntelligenceService = threatIntelligenceService;
    }

    @Override
    public void run(String... args) {
        log.info("SentinelCore Threat Intelligence Feed CLI started");
        Scanner scanner = new Scanner(System.in);

        while (true) {
            printMenu();
            String choice = scanner.nextLine().trim();

            switch (choice) {
                case "1" -> handleIpCheck(scanner);
                case "2" -> {
                    System.out.println("\nExiting SentinelCore Threat Intelligence. Goodbye.");
                    log.info("Threat Intelligence CLI exited by user");
                    return;
                }
                default -> System.out.println("\nInvalid option. Please enter 1 or 2.");
            }
        }
    }

    private void handleIpCheck(Scanner scanner) {
        System.out.print("\nEnter IP Address: ");
        String ip = scanner.nextLine().trim();

        if (ip.isBlank()) {
            System.out.println("Invalid IP address. Please enter a valid IPv4 or IPv6 address.");
            return;
        }

        try {
            ThreatIntelligenceReport report = threatIntelligenceService.lookup(ip);
            printReport(report);
        } catch (IllegalArgumentException e) {
            System.out.println(e.getMessage());
        } catch (ThreatIntelligenceException e) {
            System.out.println("\n" + e.getMessage());
        } catch (Exception e) {
            log.error("Unexpected CLI error for IP {}: {}", ip, e.getMessage());
            System.out.println("\nERROR: An unexpected error occurred. Please try again.");
        }
    }

    private void printMenu() {
        System.out.println("\n========================================");
        System.out.println("   SENTINELCORE THREAT INTELLIGENCE");
        System.out.println("========================================");
        System.out.println("  1. Check IP Reputation");
        System.out.println("  2. Exit");
        System.out.println("========================================");
        System.out.print("Enter your choice: ");
    }

    private void printReport(ThreatIntelligenceReport r) {
        System.out.println("\n========================================");
        System.out.println("      THREAT INTELLIGENCE REPORT");
        System.out.println("========================================");
        System.out.printf("%-20s: %s%n", "IP Address",       r.getIpAddress());
        System.out.printf("%-20s: %s%n", "Public IP",        r.getIsPublic());
        System.out.printf("%-20s: %s%n", "IP Version",       r.getIpVersion());
        System.out.printf("%-20s: %s%n", "Whitelisted",      r.getIsWhitelisted());
        System.out.printf("%-20s: %s%n", "Abuse Confidence", r.getAbuseConfidenceScore());
        System.out.printf("%-20s: %s%n", "Country Code",     r.getCountryCode());
        System.out.printf("%-20s: %s%n", "Usage Type",       r.getUsageType());
        System.out.printf("%-20s: %s%n", "ISP",              r.getIsp());
        System.out.printf("%-20s: %s%n", "Domain",           r.getDomain());
        System.out.printf("%-20s: %s%n", "Total Reports",    r.getTotalReports());
        System.out.printf("%-20s: %s%n", "Distinct Users",   r.getNumDistinctUsers());
        System.out.printf("%-20s: %s%n", "Last Reported",    r.getLastReportedAt());
        System.out.println("----------------------------------------");
        System.out.printf("%-20s: %s%n", "Threat Level",     r.getThreatLevel().getDisplayName());
        System.out.println("========================================");
    }
}
