package com.chandan.portscanner;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

import org.springframework.stereotype.Service;

import jakarta.servlet.http.HttpServletRequest;

@Service
public class ActivityTrackingService {

    // Store active users in memory
    private final Map<String, UserActivity> activeUsers = new ConcurrentHashMap<>();

    // ── Track user online (basic) ─────────────────────────────────
    public void trackUser(String userEmail, String userName,
            HttpServletRequest request) {
        UserActivity activity = activeUsers.getOrDefault(
                userEmail, new UserActivity()
        );

        activity.setUserEmail(userEmail);
        activity.setUserName(userName);
        activity.setIpAddress(getClientIP(request));
        activity.setBrowser(detectBrowser(request.getHeader("User-Agent")));
        activity.setDevice(detectDevice(request.getHeader("User-Agent")));
        activity.setCurrentAction("Browsing");
        activity.setLastSeen(LocalDateTime.now());
        activity.setOnline(true);

        // Get GeoIP info from server side as fallback
        GeoInfo geo = getGeoInfo(activity.getIpAddress());
        activity.setCity(geo.city);
        activity.setCountry(geo.country);
        activity.setCountryFlag(geo.flag);

        activeUsers.put(userEmail, activity);
    }

    // ── Track user with full location from browser ────────────────
    public void trackUserFull(
            String userEmail, String userName,
            String ip, String city, String country,
            String region, String flagCode,
            HttpServletRequest request) {

        UserActivity activity = activeUsers.getOrDefault(
                userEmail, new UserActivity()
        );

        activity.setUserEmail(userEmail);
        activity.setUserName(userName);
        activity.setBrowser(detectBrowser(request.getHeader("User-Agent")));
        activity.setDevice(detectDevice(request.getHeader("User-Agent")));
        activity.setCurrentAction("Browsing");
        activity.setLastSeen(LocalDateTime.now());
        activity.setOnline(true);

        // Use browser-detected location if available
        if (ip != null && !ip.isEmpty()) {
            activity.setIpAddress(ip);
            activity.setCity(city != null && !city.isEmpty() ? city : "Unknown City");
            activity.setCountry(country != null && !country.isEmpty() ? country : "Unknown");
            activity.setCountryFlag(flagCode != null && !flagCode.isEmpty()
                    ? countryCodeToFlag(flagCode) : "🌐");
        } else {
            // Fallback to server-side detection
            String serverIP = getClientIP(request);
            activity.setIpAddress(serverIP);
            GeoInfo geo = getGeoInfo(serverIP);
            activity.setCity(geo.city);
            activity.setCountry(geo.country);
            activity.setCountryFlag(geo.flag);
        }

        activeUsers.put(userEmail, activity);
    }

    // ── Track scanning started ────────────────────────────────────
    public void trackScan(String userEmail, String host) {
        UserActivity activity = activeUsers.get(userEmail);
        if (activity != null) {
            activity.setCurrentAction("Scanning " + host);
            activity.setLastScannedHost(host);
            activity.setLastSeen(LocalDateTime.now());
        }
    }

    // ── Track scan complete ───────────────────────────────────────
    public void trackScanComplete(String userEmail, int openPorts) {
        UserActivity activity = activeUsers.get(userEmail);
        if (activity != null) {
            activity.setCurrentAction(
                    "Scan complete — " + openPorts + " ports found"
            );
            activity.setLastSeen(LocalDateTime.now());
        }
    }

    // ── Track user offline ────────────────────────────────────────
    public void trackOffline(String userEmail) {
        UserActivity activity = activeUsers.get(userEmail);
        if (activity != null) {
            activity.setOnline(false);
            activity.setCurrentAction("Offline");
            activity.setLastSeen(LocalDateTime.now());
        }
    }

    // ── Get all users sorted by last seen ─────────────────────────
    public List<UserActivity> getActiveUsers() {
        return activeUsers.values()
                .stream()
                .sorted((a, b) -> b.getLastSeen().compareTo(a.getLastSeen()))
                .collect(Collectors.toList());
    }

    // ── Get online users count ────────────────────────────────────
    public long getOnlineCount() {
        return activeUsers.values()
                .stream()
                .filter(UserActivity::isOnline)
                .count();
    }

    // ── Get real client IP from request headers ───────────────────
    private String getClientIP(HttpServletRequest request) {
        String[] headers = {
            "X-Forwarded-For",
            "X-Real-IP",
            "Proxy-Client-IP",
            "WL-Proxy-Client-IP"
        };

        for (String header : headers) {
            String ip = request.getHeader(header);
            if (ip != null && !ip.isEmpty()
                    && !"unknown".equalsIgnoreCase(ip)) {
                return ip.split(",")[0].trim();
            }
        }

        String ip = request.getRemoteAddr();
        if ("127.0.0.1".equals(ip)
                || "0:0:0:0:0:0:0:1".equals(ip)) {
            return getRealPublicIP();
        }
        return ip;
    }

    // ── Fetch real public IP from internet ────────────────────────
    private String getRealPublicIP() {
        try {
            java.net.URL url = new java.net.URL("https://api.ipify.org");
            java.net.HttpURLConnection conn
                    = (java.net.HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(3000);
            java.io.BufferedReader reader
                    = new java.io.BufferedReader(
                            new java.io.InputStreamReader(conn.getInputStream())
                    );
            String realIP = reader.readLine().trim();
            reader.close();
            return realIP;
        } catch (Exception e) {
            return "Unknown";
        }
    }

    // ── Detect browser from User-Agent ────────────────────────────
    private String detectBrowser(String ua) {
        if (ua == null) {
            return "Unknown";
        }
        if (ua.contains("Edg")) {
            return "Edge";
        }
        if (ua.contains("Chrome")) {
            return "Chrome";
        }
        if (ua.contains("Firefox")) {
            return "Firefox";
        }
        if (ua.contains("Safari")) {
            return "Safari";
        }
        if (ua.contains("Opera")) {
            return "Opera";
        }
        return "Unknown";
    }

    // ── Detect device type from User-Agent ────────────────────────
    private String detectDevice(String ua) {
        if (ua == null) {
            return "Desktop";
        }
        if (ua.contains("Mobile") || ua.contains("Android")) {
            return "Mobile";
        }
        if (ua.contains("Tablet") || ua.contains("iPad")) {
            return "Tablet";
        }
        return "Desktop";
    }

    // ── GeoIP lookup using free ip-api.com ────────────────────────
    public GeoInfo getGeoInfo(String ip) {
        try {
            if (ip == null || ip.equals("Unknown")
                    || ip.startsWith("192.168") || ip.startsWith("10.")
                    || ip.startsWith("172.")) {
                return new GeoInfo("Local Network", "Private IP", "🏠");
            }

            String url = "http://ip-api.com/json/" + ip
                    + "?fields=status,country,city,countryCode,regionName";

            java.net.URL apiUrl = new java.net.URL(url);
            java.net.HttpURLConnection conn
                    = (java.net.HttpURLConnection) apiUrl.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(4000);
            conn.setReadTimeout(4000);

            java.io.BufferedReader reader = new java.io.BufferedReader(
                    new java.io.InputStreamReader(conn.getInputStream())
            );

            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line);
            }
            reader.close();
            String json = sb.toString();
            String country = extractJson(json, "country");
            String city = extractJson(json, "city");
            String countryCode = extractJson(json, "countryCode");
            String flag = countryCodeToFlag(countryCode);

            return new GeoInfo(
                    city.isEmpty() ? "Unknown City" : city,
                    country.isEmpty() ? "Unknown Country" : country,
                    flag
            );

        } catch (Exception e) {
            return new GeoInfo("Unknown City", "Unknown", "🌐");
        }
    }

    // ── Extract value from JSON string ────────────────────────────
    private String extractJson(String json, String key) {
        try {
            String search = "\"" + key + "\":\"";
            int start = json.indexOf(search);
            if (start == -1) {
                return "";
            }
            start += search.length();
            int end = json.indexOf("\"", start);
            return json.substring(start, end);
        } catch (Exception e) {
            return "";
        }
    }

    // ── Convert country code to emoji flag ────────────────────────
    private String countryCodeToFlag(String code) {
        if (code == null || code.length() != 2) {
            return "🌐";
        }
        try {
            int first = Character.codePointAt(code, 0) - 'A' + 0x1F1E6;
            int second = Character.codePointAt(code, 1) - 'A' + 0x1F1E6;
            return new String(Character.toChars(first))
                    + new String(Character.toChars(second));
        } catch (Exception e) {
            return "🌐";
        }
    }

    // ── GeoInfo inner class ───────────────────────────────────────
    public static class GeoInfo {

        public String city;
        public String country;
        public String flag;

        public GeoInfo(String city, String country, String flag) {
            this.city = city;
            this.country = country;
            this.flag = flag;
        }
    }
}
