package com.chandan.portscanner;

import java.util.stream.Collectors;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin")
@CrossOrigin(origins = "*")
public class AdminController {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private ScanHistoryRepository scanHistoryRepository;

    // Secret admin key - only YOU know this!
    private static final String ADMIN_KEY = "chandan@admin123";

    @GetMapping("/users")
    public Object getAllUsers(@RequestParam String key) {
        if (!ADMIN_KEY.equals(key)) {
            return "❌ Access Denied! Invalid admin key.";
        }

        return userRepository.findAll()
                .stream()
                .map(user -> new AdminUserView(
                user.getId(),
                user.getName(),
                user.getEmail(),
                scanHistoryRepository.countByUserEmail(user.getEmail()),
                scanHistoryRepository.sumOpenPortsByEmail(user.getEmail()),
                scanHistoryRepository.sumHighRiskByEmail(user.getEmail())
        ))
                .collect(Collectors.toList());
    }

    @GetMapping("/scans")
    public Object getAllScans(@RequestParam String key) {
        if (!ADMIN_KEY.equals(key)) {
            return "❌ Access Denied! Invalid admin key.";
        }
        return scanHistoryRepository
                .findAll()
                .stream()
                .sorted((a, b) -> b.getScannedAt().compareTo(a.getScannedAt()))
                .limit(50)
                .collect(Collectors.toList());
    }

    @GetMapping("/stats")
    public Object getAdminStats(@RequestParam String key) {
        if (!ADMIN_KEY.equals(key)) {
            return "❌ Access Denied! Invalid admin key.";
        }

        long totalUsers = userRepository.count();
        long totalScans = scanHistoryRepository.count();

        return new AdminStats(totalUsers, totalScans);
    }
}
