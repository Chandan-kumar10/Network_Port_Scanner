package com.chandan.portscanner;

import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/threat")
@CrossOrigin(origins = "*")
public class ThreatIntelController {

    @Autowired
    private ThreatIntelService threatIntelService;

    // Get latest CVE threats
    @GetMapping("/latest")
    public List<ThreatIntelService.ThreatData> getLatestThreats() {
        return threatIntelService.getLatestThreats();
    }

    // Get risk score for a specific port
    @GetMapping("/port/{port}")
    public ThreatIntelService.PortRiskScore getPortRisk(
            @PathVariable int port) {
        return threatIntelService.getPortRiskScore(port);
    }

    // Get risk scores for multiple ports
    @GetMapping("/ports")
    public List<ThreatIntelService.PortRiskScore> getPortsRisk(
            @RequestParam String ports) {
        return java.util.Arrays.stream(ports.split(","))
                .map(String::trim)
                .filter(p -> !p.isEmpty())
                .map(p -> {
                    try {
                        return threatIntelService.getPortRiskScore(
                                Integer.parseInt(p)
                        );
                    } catch (Exception e) {
                        return null;
                    }
                })
                .filter(p -> p != null)
                .collect(java.util.stream.Collectors.toList());
    }

    // Get global threat statistics
    @GetMapping("/stats")
    public ThreatIntelService.ThreatStats getThreatStats() {
        return threatIntelService.getStats();
    }
}
