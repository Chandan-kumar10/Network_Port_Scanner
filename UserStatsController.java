package com.chandan.portscanner;

import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/user")
@CrossOrigin(origins = "*")
public class UserStatsController {

    @Autowired
    private ScanHistoryRepository scanHistoryRepository;

    // Get user stats
    @GetMapping("/stats")
    public UserStatsResponse getStats(@RequestParam String email) {

        long totalScans = scanHistoryRepository.countByUserEmail(email);
        long totalPorts = scanHistoryRepository.sumOpenPortsByEmail(email);
        long highRisk = scanHistoryRepository.sumHighRiskByEmail(email);
        long uniqueHosts = scanHistoryRepository.countDistinctHostsByEmail(email);

        List<String> topHosts = scanHistoryRepository.findTopHostByEmail(email);
        String topHost = topHosts.isEmpty() ? "—" : topHosts.get(0);

        // Count how many times top host was scanned
        long topHostCount = scanHistoryRepository
                .findByUserEmailOrderByScannedAtDesc(email)
                .stream()
                .filter(s -> s.getHost().equals(topHost))
                .count();

        return new UserStatsResponse(
                totalScans, totalPorts, highRisk,
                uniqueHosts, topHost, topHostCount
        );
    }

    // Get user scan history
    @GetMapping("/history")
    public List<ScanHistory> getHistory(@RequestParam String email) {
        return scanHistoryRepository
                .findByUserEmailOrderByScannedAtDesc(email)
                .stream()
                .limit(10)
                .toList();
    }
}
