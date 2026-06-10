package com.chandan.portscanner;

public class UserStatsResponse {

    private long totalScans;
    private long totalPorts;
    private long highRiskCount;
    private long uniqueHosts;
    private String topHost;
    private long topHostCount;

    public UserStatsResponse(long totalScans, long totalPorts,
            long highRiskCount, long uniqueHosts,
            String topHost, long topHostCount) {
        this.totalScans = totalScans;
        this.totalPorts = totalPorts;
        this.highRiskCount = highRiskCount;
        this.uniqueHosts = uniqueHosts;
        this.topHost = topHost;
        this.topHostCount = topHostCount;
    }

    // Getters
    public long getTotalScans() {
        return totalScans;
    }

    public long getTotalPorts() {
        return totalPorts;
    }

    public long getHighRiskCount() {
        return highRiskCount;
    }

    public long getUniqueHosts() {
        return uniqueHosts;
    }

    public String getTopHost() {
        return topHost;
    }

    public long getTopHostCount() {
        return topHostCount;
    }
}
