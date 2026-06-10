package com.chandan.portscanner;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;

@RestController
@RequestMapping("/auth")
@CrossOrigin(origins = "*")
public class PasswordResetController {

    @Autowired
    private PasswordResetService passwordResetService;

    // ── Set your base URL here ────────────────────────────────────
    // For localhost testing: http://192.168.1.XXX:8080
    // After deployment:      https://yourapp.railway.app
    @Value("${app.base-url:}")
    private String configuredBaseUrl;

    @PostMapping("/forgot-password")
    public String forgotPassword(
            @RequestParam String email,
            HttpServletRequest request) {

        // Use configured URL or detect automatically
        String baseUrl = getBaseUrl(request);

        String result = passwordResetService
                .sendResetEmail(email, baseUrl);

        return switch (result) {
            case "SENT" ->
                "✅ Reset link sent! Check your email.";
            case "NOT_FOUND" ->
                "❌ No account found with this email.";
            case "EMAIL_ERROR" ->
                "❌ Could not send email. Try again.";
            default ->
                "❌ Something went wrong.";
        };
    }

    @GetMapping("/validate-token")
    public String validateToken(@RequestParam String token) {
        return passwordResetService.validateToken(token);
    }

    @PostMapping("/reset-password")
    public String resetPassword(
            @RequestParam String token,
            @RequestParam String newPassword) {

        if (newPassword == null || newPassword.length() < 6) {
            return "❌ Password must be at least 6 characters.";
        }

        String result = passwordResetService
                .resetPassword(token, newPassword);

        return switch (result) {
            case "SUCCESS" ->
                "✅ Password reset successfully!";
            case "EXPIRED" ->
                "❌ Link expired. Request a new one.";
            case "USED" ->
                "❌ Link already used. Request a new one.";
            case "INVALID" ->
                "❌ Invalid reset link.";
            default ->
                "❌ Something went wrong.";
        };
    }

    // ── Smart base URL detection ──────────────────────────────────
    private String getBaseUrl(HttpServletRequest request) {

        // 1. Use configured URL if set in properties
        if (configuredBaseUrl != null
                && !configuredBaseUrl.isEmpty()) {
            return configuredBaseUrl;
        }

        // 2. Check forwarded headers (for deployment)
        String forwarded = request.getHeader("X-Forwarded-Proto");
        String forwardedHost = request.getHeader("X-Forwarded-Host");

        if (forwarded != null && forwardedHost != null) {
            return forwarded + "://" + forwardedHost;
        }

        // 3. Use request host directly
        String scheme = request.getScheme();
        String host = request.getServerName();
        int port = request.getServerPort();

        // If localhost — replace with actual network IP
        if ("localhost".equals(host) || "127.0.0.1".equals(host)) {
            String networkIP = getNetworkIP();
            if (networkIP != null) {
                host = networkIP;
            }
        }

        // Don't add port if standard
        if ((scheme.equals("http") && port == 80)
                || (scheme.equals("https") && port == 443)) {
            return scheme + "://" + host;
        }

        return scheme + "://" + host + ":" + port;
    }

    // ── Get real network IP automatically ─────────────────────────
    private String getNetworkIP() {
        try {
            java.util.Enumeration<java.net.NetworkInterface> interfaces
                    = java.net.NetworkInterface.getNetworkInterfaces();

            while (interfaces.hasMoreElements()) {
                java.net.NetworkInterface iface
                        = interfaces.nextElement();

                if (iface.isLoopback() || !iface.isUp()) {
                    continue;
                }

                java.util.Enumeration<java.net.InetAddress> addresses
                        = iface.getInetAddresses();

                while (addresses.hasMoreElements()) {
                    java.net.InetAddress addr = addresses.nextElement();

                    // Only IPv4 and private network
                    if (addr instanceof java.net.Inet4Address
                            && !addr.isLoopbackAddress()) {
                        String ip = addr.getHostAddress();
                        // Must be local network IP
                        if (ip.startsWith("192.168.")
                                || ip.startsWith("10.")
                                || ip.startsWith("172.")) {
                            System.out.println(
                                    "✅ Using network IP: " + ip
                            );
                            return ip;
                        }
                    }
                }
            }
        } catch (Exception e) {
            System.err.println("Could not detect network IP: " + e.getMessage());
        }
        return null;
    }
}
