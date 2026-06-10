package com.chandan.portscanner;

import java.util.List;
import java.util.stream.Collectors;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class PortScannerController {

    @Autowired
    private PortScannerService portScannerService;

    @Autowired
    private EmailService emailService;

    @Autowired
    private ScanHistoryRepository scanHistoryRepository;

    @Autowired
    private ActivityTrackingService activityService;

    @Autowired
    private NotificationService notificationService;

    private static final List<Integer> HIGH_RISK_PORTS = List.of(
            21, 22, 23, 135, 139, 445,
            3306, 3389, 5432, 5900, 6379, 27017
    );

    @GetMapping("/scan")
    public ScanResult scan(
            @RequestParam String host,
            @RequestParam(defaultValue = "1") int startPort,
            @RequestParam(defaultValue = "1024") int endPort,
            @RequestParam(required = false) String email,
            @RequestParam(required = false) String userEmail,
            @RequestParam(required = false) String userName,
            HttpServletRequest request) {

        // Track scanning activity
        if (userEmail != null && !userEmail.isEmpty()) {
            activityService.trackUser(
                    userEmail,
                    userName != null ? userName : "User",
                    request
            );
            activityService.trackScan(userEmail, host);
        }

        long start = System.currentTimeMillis();
        ScanResult result = portScannerService.scan(host, startPort, endPort);
        long duration = System.currentTimeMillis() - start;

        ScanResult finalResult = new ScanResult(
                result.getHost(),
                result.getStartPort(),
                result.getEndPort(),
                result.getOpenPorts(),
                result.getPortServices(),
                duration
        );

        // Find high risk ports
        List<Integer> highRiskFound = finalResult.getOpenPorts()
                .stream()
                .filter(HIGH_RISK_PORTS::contains)
                .collect(Collectors.toList());

        // Save to database
        if (userEmail != null && !userEmail.isEmpty()) {
            ScanHistory history = new ScanHistory();
            history.setUserEmail(userEmail);
            history.setHost(host);
            history.setStartPort(startPort);
            history.setEndPort(endPort);
            history.setOpenPortsCount(finalResult.getOpenPorts().size());
            history.setHighRiskCount(highRiskFound.size());
            history.setScanDurationMs(duration);
            history.setOpenPortsList(
                    finalResult.getOpenPorts().toString()
            );
            scanHistoryRepository.save(history);

            // Track scan complete
            activityService.trackScanComplete(
                    userEmail,
                    finalResult.getOpenPorts().size()
            );

            // Save notification if high risk found
            if (!highRiskFound.isEmpty()) {
                notificationService.addNotification(
                        userEmail,
                        userName != null ? userName : "User",
                        host,
                        highRiskFound
                );
            }
        }

        // Send email alert
        if (email != null && !email.isEmpty()
                && !highRiskFound.isEmpty()) {
            emailService.sendHighRiskAlert(email, host, highRiskFound);
        }

        return finalResult;
    }
}
