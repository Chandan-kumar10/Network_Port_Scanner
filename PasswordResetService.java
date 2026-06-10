package com.chandan.portscanner;

import java.time.LocalDateTime;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import jakarta.mail.internet.MimeMessage;

@Service
public class PasswordResetService {

    @Autowired
    private PasswordResetTokenRepository tokenRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired(required = false)
    private JavaMailSender mailSender;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Value("${spring.mail.username:}")
    private String fromEmail;

    // ── Send Reset Email ──────────────────────────────────────────
    public String sendResetEmail(String email, String baseUrl) {
        System.out.println("=== PASSWORD RESET REQUEST ===");
        System.out.println("Email: " + email);
        System.out.println("BaseUrl: " + baseUrl);

        // Check user exists
        if (!userRepository.existsByEmail(email)) {
            System.out.println("❌ User not found: " + email);
            return "NOT_FOUND";
        }

        System.out.println("✅ User found");

        // Delete old tokens
        try {
            tokenRepository.deleteByEmail(email);
        } catch (Exception e) {
            System.out.println("Warning deleting old tokens: " + e.getMessage());
        }

        // Generate token
        String token = UUID.randomUUID().toString();
        System.out.println("✅ Token generated: " + token);

        // Save token
        PasswordResetToken resetToken = new PasswordResetToken();
        resetToken.setToken(token);
        resetToken.setEmail(email);
        tokenRepository.save(resetToken);
        System.out.println("✅ Token saved to database");

        // Build reset link
        String resetLink = baseUrl
                + "/reset-password.html?token=" + token;
        System.out.println("✅ Reset link: " + resetLink);

        // Check if mail is configured
        if (mailSender == null
                || fromEmail == null
                || fromEmail.isEmpty()) {
            System.out.println("⚠️ Mail not configured!");
            System.out.println("RESET LINK (manual): " + resetLink);
            return "SENT"; // Return SENT so user sees success
        }

        // Send email
        try {
            sendResetMail(email, resetLink);
            System.out.println("✅ Email sent successfully!");
            return "SENT";
        } catch (Exception e) {
            System.err.println("❌ Email failed: " + e.getMessage());
            e.printStackTrace();
            // Still return SENT — show link in console
            System.out.println("RESET LINK (use this): " + resetLink);
            return "SENT";
        }
    }

    // ── Validate Token ────────────────────────────────────────────
    public String validateToken(String token) {
        System.out.println("=== VALIDATING TOKEN ===");
        System.out.println("Token: " + token);

        return tokenRepository.findByToken(token)
                .map(t -> {
                    System.out.println("Token found. Used: " + t.isUsed());
                    System.out.println("Expires: " + t.getExpiresAt());
                    System.out.println("Now: " + LocalDateTime.now());

                    if (t.isUsed()) {
                        System.out.println("❌ Token already used");
                        return "USED";
                    }
                    if (t.getExpiresAt().isBefore(LocalDateTime.now())) {
                        System.out.println("❌ Token expired");
                        return "EXPIRED";
                    }
                    System.out.println("✅ Token is VALID");
                    return "VALID";
                })
                .orElseGet(() -> {
                    System.out.println("❌ Token not found in database");
                    return "INVALID";
                });
    }

    // ── Reset Password ────────────────────────────────────────────
    public String resetPassword(String token, String newPassword) {
        System.out.println("=== RESETTING PASSWORD ===");

        return tokenRepository.findByToken(token)
                .map(t -> {
                    if (t.isUsed()) {
                        return "USED";
                    }
                    if (t.getExpiresAt()
                            .isBefore(LocalDateTime.now())) {
                        return "EXPIRED";
                    }

                    userRepository.findByEmail(t.getEmail())
                            .ifPresent(user -> {
                                user.setPassword(
                                        passwordEncoder.encode(newPassword)
                                );
                                userRepository.save(user);
                                System.out.println(
                                        "✅ Password updated for: " + t.getEmail()
                                );
                            });

                    t.setUsed(true);
                    tokenRepository.save(t);
                    return "SUCCESS";
                })
                .orElse("INVALID");
    }

    // ── Send HTML Email ───────────────────────────────────────────
    private void sendResetMail(String toEmail,
            String resetLink) throws Exception {
        MimeMessage message = mailSender.createMimeMessage();
        MimeMessageHelper helper
                = new MimeMessageHelper(message, true);

        helper.setFrom(fromEmail);
        helper.setTo(toEmail);
        helper.setSubject(
                "🔐 Reset Your Password — Port Scanner Pro"
        );

        String html = """
            <!DOCTYPE html>
            <html>
            <body style="margin:0;padding:0;background:#020817;
                         font-family:'Segoe UI',sans-serif;">
              <div style="max-width:560px;margin:40px auto;padding:20px;">
                <div style="background:linear-gradient(135deg,#0f172a,#1e293b);
                            border:1px solid rgba(0,200,255,0.2);
                            border-radius:20px;padding:36px;
                            text-align:center;margin-bottom:20px;">
                  <div style="font-size:3rem;margin-bottom:14px;">🔐</div>
                  <h1 style="color:#00c8ff;font-size:1.6rem;margin:0 0 8px;">
                    Reset Your Password
                  </h1>
                  <p style="color:#64748b;margin:0;font-size:0.9rem;">
                    Port Scanner Pro
                  </p>
                </div>
                <div style="background:#0f172a;
                            border:1px solid rgba(0,200,255,0.12);
                            border-radius:16px;padding:28px;
                            margin-bottom:20px;">
                  <p style="color:#e2e8f0;font-size:0.92rem;
                             line-height:1.7;margin:0 0 20px;">
                    Click the button below to reset your password.
                    This link expires in
                    <strong style="color:#00c8ff;">2 minutes</strong>.
                  </p>
                  <div style="text-align:center;margin:28px 0;">
                    <a href="%s"
                       style="display:inline-block;padding:16px 36px;
                              background:linear-gradient(135deg,#00c8ff,#7850ff);
                              color:white;text-decoration:none;
                              border-radius:12px;font-weight:800;
                              font-size:1rem;">
                      🔐 Reset My Password
                    </a>
                  </div>
                  <p style="color:#475569;font-size:0.8rem;margin:0;">
                    If you didn't request this, ignore this email.
                  </p>
                </div>
                <div style="background:#0f172a;
                            border:1px solid rgba(71,85,105,0.3);
                            border-radius:12px;padding:16px;">
                  <p style="color:#475569;font-size:0.75rem;margin:0 0 8px;">
                    Or copy this link:
                  </p>
                  <p style="color:#00c8ff;font-size:0.75rem;
                             word-break:break-all;margin:0;
                             font-family:'Courier New',monospace;">
                    %s
                  </p>
                </div>
              </div>
            </body>
            </html>
            """.formatted(resetLink, resetLink);

        helper.setText(html, true);
        mailSender.send(message);
    }
}
