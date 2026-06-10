package com.chandan.portscanner;

public class AdminStats {

    private long totalUsers;
    private long totalScans;

    public AdminStats(long totalUsers, long totalScans) {
        this.totalUsers = totalUsers;
        this.totalScans = totalScans;
    }

    public long getTotalUsers() {
        return totalUsers;
    }

    public long getTotalScans() {
        return totalScans;
    }
}
