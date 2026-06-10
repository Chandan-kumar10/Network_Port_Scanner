package com.chandan.portscanner;

import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/notifications")
@CrossOrigin(origins = "*")
public class NotificationController {

    @Autowired
    private NotificationService notificationService;

    private static final String ADMIN_KEY = "chandan@admin123";

    // Get all notifications (admin only)
    @GetMapping("/all")
    public Object getAll(@RequestParam String key) {
        if (!ADMIN_KEY.equals(key)) {
            return "❌ Access Denied!";
        }
        return notificationService.getAll();
    }

    // Get unread count (admin only)
    @GetMapping("/unread")
    public Object getUnread(@RequestParam String key) {
        if (!ADMIN_KEY.equals(key)) {
            return "❌ Access Denied!";
        }
        return notificationService.getUnreadCount();
    }

    // Get user notifications
    @GetMapping("/user")
    public List<NotificationService.PortNotification> getUserNotifs(
            @RequestParam String email) {
        return notificationService.getAll()
                .stream()
                .filter(n -> n.getUserEmail().equals(email))
                .toList();
    }

    // Mark all as read
    @PostMapping("/read-all")
    public String markAllRead(@RequestParam String key) {
        if (!ADMIN_KEY.equals(key)) {
            return "❌ Access Denied!";
        }
        notificationService.markAllRead();
        return "✅ Marked all read";
    }

    // Mark one as read
    @PostMapping("/read")
    public String markRead(@RequestParam String id) {
        notificationService.markRead(id);
        return "✅ Marked read";
    }

    // Clear all notifications
    @DeleteMapping("/clear")
    public String clearAll(@RequestParam String key) {
        if (!ADMIN_KEY.equals(key)) {
            return "❌ Access Denied!";
        }
        notificationService.clearAll();
        return "✅ Cleared all";
    }
}
