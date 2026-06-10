package com.chandan.portscanner;

import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;

import jakarta.mail.internet.MimeMessage;

@Service
public class EmailService {

    @Autowired
    private JavaMailSender mailSender;

    @Value("${spring.mail.username}")
    private String fromEmail;

    public void sendHighRiskAlert(String toEmail, String host,
            List<Integer> highRiskPorts) {
        try {
            MimeMessage message = mailSender.createMimeMessage();
            MimeMessageHelper helper = new MimeMessageHelper(message, true);

            helper.setFrom(fromEmail);
            helper.setTo(toEmail);
            helper.setSubject("🚨 HIGH RISK Ports Detected — Port Scanner Pro");

            String html = buildEmailHtml(host, highRiskPorts);
            helper.setText(html, true);

            mailSender.send(message);
            System.out.println("✅ Alert email sent to: " + toEmail);

        } catch (Exception e) {
            System.err.println("❌ Email failed: " + e.getMessage());
        }
    }

    private String buildEmailHtml(String host, List<Integer> ports) {
        StringBuilder rows = new StringBuilder();
        for (int port : ports) {
            String service = getServiceName(port);
            rows.append("""
                <tr>
                    <td style="padding:12px 16px;border-bottom:1px solid #1e293b;
                               font-family:monospace;color:#00c8ff;font-size:1rem;">
                        %d
                    </td>
                    <td style="padding:12px 16px;border-bottom:1px solid #1e293b;">
                        <span style="background:rgba(239,68,68,0.15);color:#f87171;
                                     padding:3px 10px;border-radius:20px;font-size:0.8rem;
                                     border:1px solid rgba(239,68,68,0.3);">
                            ● OPEN
                        </span>
                    </td>
                    <td style="padding:12px 16px;border-bottom:1px solid #1e293b;
                               color:#94a3b8;font-size:0.85rem;">
                        %s
                    </td>
                    <td style="padding:12px 16px;border-bottom:1px solid #1e293b;">
                        <span style="color:#f87171;font-weight:700;">🔴 HIGH</span>
                    </td>
                </tr>
                """.formatted(port, service));
        }

        return """
            <!DOCTYPE html>
            <html>
            <body style="margin:0;padding:0;background:#020817;
                         font-family:'Segoe UI',sans-serif;">
              <div style="max-width:600px;margin:40px auto;padding:20px;">

                <!-- Header -->
                <div style="background:linear-gradient(135deg,#0f172a,#1e293b);
                            border:1px solid rgba(239,68,68,0.3);
                            border-radius:16px;padding:32px;text-align:center;
                            margin-bottom:24px;">
                  <div style="font-size:3rem;margin-bottom:12px;">🚨</div>
                  <h1 style="color:#f87171;font-size:1.6rem;margin:0 0 8px;">
                    HIGH RISK Alert
                  </h1>
                  <p style="color:#64748b;margin:0;font-size:0.9rem;">
                    Port Scanner Pro — Security Notification
                  </p>
                </div>

                <!-- Warning box -->
                <div style="background:rgba(239,68,68,0.08);
                            border:1px solid rgba(239,68,68,0.25);
                            border-radius:12px;padding:18px 22px;
                            margin-bottom:24px;">
                  <p style="color:#fca5a5;margin:0;font-size:0.92rem;
                             line-height:1.6;">
                    ⚠️ A scan of <strong style="color:#f87171;">%s</strong>
                    detected <strong style="color:#f87171;">%d high-risk
                    open port(s)</strong> that may expose your system to
                    security threats.
                  </p>
                </div>

                <!-- Table -->
                <div style="background:#0f172a;border:1px solid #1e293b;
                            border-radius:12px;overflow:hidden;
                            margin-bottom:24px;">
                  <div style="background:#1e293b;padding:12px 16px;">
                    <span style="color:#64748b;font-size:0.7rem;
                                 text-transform:uppercase;letter-spacing:2px;">
                      Detected High Risk Ports
                    </span>
                  </div>
                  <table style="width:100%%;border-collapse:collapse;">
                    <thead>
                      <tr style="background:rgba(0,200,255,0.04);">
                        <th style="padding:10px 16px;text-align:left;
                                   color:#334155;font-size:0.65rem;
                                   text-transform:uppercase;letter-spacing:2px;">
                          Port
                        </th>
                        <th style="padding:10px 16px;text-align:left;
                                   color:#334155;font-size:0.65rem;
                                   text-transform:uppercase;letter-spacing:2px;">
                          Status
                        </th>
                        <th style="padding:10px 16px;text-align:left;
                                   color:#334155;font-size:0.65rem;
                                   text-transform:uppercase;letter-spacing:2px;">
                          Service
                        </th>
                        <th style="padding:10px 16px;text-align:left;
                                   color:#334155;font-size:0.65rem;
                                   text-transform:uppercase;letter-spacing:2px;">
                          Risk
                        </th>
                      </tr>
                    </thead>
                    <tbody>%s</tbody>
                  </table>
                </div>

                <!-- Advice -->
                <div style="background:#0f172a;border:1px solid #1e293b;
                            border-radius:12px;padding:20px 22px;
                            margin-bottom:24px;">
                  <p style="color:#00c8ff;font-size:0.78rem;
                             text-transform:uppercase;letter-spacing:2px;
                             margin:0 0 12px;">
                    🔐 Recommended Actions
                  </p>
                  <ul style="color:#64748b;font-size:0.85rem;
                              line-height:2;margin:0;padding-left:20px;">
                    <li>Close unnecessary open ports via firewall settings</li>
                    <li>Update services running on these ports</li>
                    <li>Use VPN if remote access is required</li>
                    <li>Enable Windows Firewall for protection</li>
                  </ul>
                </div>

                <!-- Footer -->
                <div style="text-align:center;">
                  <p style="color:#1e293b;font-size:0.75rem;margin:0;">
                    Sent by Port Scanner Pro •
                    This is an automated security alert
                  </p>
                </div>

              </div>
            </body>
            </html>
            """.formatted(host, ports.size(), rows.toString());
    }

    private String getServiceName(int port) {
        return switch (port) {
            case 21 ->
                "FTP — File Transfer";
            case 22 ->
                "SSH — Secure Shell";
            case 23 ->
                "Telnet — Remote Login";
            case 135 ->
                "RPC — Remote Procedure Call";
            case 139 ->
                "NetBIOS — Network Sharing";
            case 445 ->
                "SMB — File Sharing";
            case 3306 ->
                "MySQL — Database";
            case 3389 ->
                "RDP — Remote Desktop";
            case 5432 ->
                "PostgreSQL — Database";
            case 5900 ->
                "VNC — Remote Desktop";
            case 6379 ->
                "Redis — Cache Server";
            case 27017 ->
                "MongoDB — Database";
            default ->
                "Unknown Service";
        };
    }
}
