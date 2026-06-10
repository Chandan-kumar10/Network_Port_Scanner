package com.chandan.portscanner;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;
import jakarta.servlet.http.HttpServletRequest;

@RestController
@RequestMapping("/api/activity")
@CrossOrigin(origins = "*")
public class ActivityController {

    @Autowired
    private ActivityTrackingService activityService;

    private static final String ADMIN_KEY = "chandan@admin123";

    // Track user online — now accepts location from browser
    @PostMapping("/online")
    public String trackOnline(
            @RequestParam String userEmail,
            @RequestParam String userName,
            @RequestParam(required = false) String ip,
            @RequestParam(required = false) String city,
            @RequestParam(required = false) String country,
            @RequestParam(required = false) String region,
            @RequestParam(required = false) String flag,
            HttpServletRequest request) {

        activityService.trackUserFull(
                userEmail, userName,
                ip, city, country, region, flag,
                request
        );
        return "tracked";
    }

    // Track user offline
    @PostMapping("/offline")
    public String trackOffline(@RequestParam String userEmail) {
        activityService.trackOffline(userEmail);
        return "offline";
    }

    // Track scanning
    @PostMapping("/scanning")
    public String trackScanning(
            @RequestParam String userEmail,
            @RequestParam String host) {
        activityService.trackScan(userEmail, host);
        return "scanning";
    }

    // Track scan complete
    @PostMapping("/complete")
    public String trackComplete(
            @RequestParam String userEmail,
            @RequestParam int openPorts) {
        activityService.trackScanComplete(userEmail, openPorts);
        return "complete";
    }

    // Get GeoIP for any IP
    @GetMapping("/geoip")
    public ActivityTrackingService.GeoInfo getGeoIP(
            @RequestParam String ip) {
        return activityService.getGeoInfo(ip);
    }

    // Admin — get all user activities
    @GetMapping("/users")
    public Object getActiveUsers(@RequestParam String key) {
        if (!ADMIN_KEY.equals(key)) {
            return "❌ Access Denied!";
        }
        return activityService.getActiveUsers();
    }

    // Admin — get online count
    @GetMapping("/count")
    public Object getOnlineCount(@RequestParam String key) {
        if (!ADMIN_KEY.equals(key)) {
            return "❌ Access Denied!";
        }
        return activityService.getOnlineCount();
    }
}
