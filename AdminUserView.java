package com.chandan.portscanner;

public class AdminUserView {

    private Long id;
    private String name;
    private String email;
    private long totalScans;
    private long totalPorts;
    private long highRiskCount;

    public AdminUserView(Long id, String name, String email,
            long totalScans, long totalPorts,
            long highRiskCount) {
        this.id = id;
        this.name = name;
        this.email = email;
        this.totalScans = totalScans;
        this.totalPorts = totalPorts;
        this.highRiskCount = highRiskCount;
    }

    // Getters
    public Long getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public String getEmail() {
        return email;
    }

    public long getTotalScans() {
        return totalScans;
    }

    public long getTotalPorts() {
        return totalPorts;
    }

    public long getHighRiskCount() {
        return highRiskCount;
    }
}
