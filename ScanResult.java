package com.chandan.portscanner;

import java.util.List;
import java.util.Map;

public class ScanResult {

    private String host;
    private int startPort;
    private int endPort;
    private List<Integer> openPorts;
    private Map<Integer, String> portServices;
    private long scanDurationMs;

    public ScanResult(String host, int startPort, int endPort,
            List<Integer> openPorts, Map<Integer, String> portServices,
            long scanDurationMs) {
        this.host = host;
        this.startPort = startPort;
        this.endPort = endPort;
        this.openPorts = openPorts;
        this.portServices = portServices;
        this.scanDurationMs = scanDurationMs;
    }

    public String getHost() {
        return host;
    }

    public int getStartPort() {
        return startPort;
    }

    public int getEndPort() {
        return endPort;
    }

    public List<Integer> getOpenPorts() {
        return openPorts;
    }

    public Map<Integer, String> getPortServices() {
        return portServices;
    }

    public long getScanDurationMs() {
        return scanDurationMs;
    }
}
