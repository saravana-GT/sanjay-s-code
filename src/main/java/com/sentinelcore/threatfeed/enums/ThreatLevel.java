package com.sentinelcore.threatfeed.enums;

public enum ThreatLevel {

    SAFE(0, 20, "SAFE"),
    SUSPICIOUS(21, 50, "SUSPICIOUS"),
    HIGH_RISK(51, 75, "HIGH RISK"),
    CRITICAL(76, 100, "CRITICAL");

    private final int minScore;
    private final int maxScore;
    private final String displayName;

    ThreatLevel(int minScore, int maxScore, String displayName) {
        this.minScore = minScore;
        this.maxScore = maxScore;
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }

    public static ThreatLevel fromScore(int score) {
        if (score <= 20) return SAFE;
        if (score <= 50) return SUSPICIOUS;
        if (score <= 75) return HIGH_RISK;
        return CRITICAL;
    }
}
