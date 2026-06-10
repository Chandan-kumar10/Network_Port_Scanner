package com.chandan.portscanner;

import org.springframework.stereotype.Service;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentLinkedDeque;

@Service
public class NotificationService {

    // Store recent notifications
    private final Deque<PortNotification> notifications
            = new ConcurrentLinkedDeque<>();

    private static final int MAX_NOTIFICATIONS = 50;

    // Add new notification
    public void addNotification(String userEmail, String userName,
            String host, List<Integer> highRiskPorts) {
        PortNotification notif = new PortNotification();
        notif.setId(UUID.randomUUID().toString());
        notif.setUserEmail(userEmail);
        notif.setUserName(userName);
        notif.setHost(host);
        notif.setHighRiskPorts(highRiskPorts);
        notif.setTimestamp(LocalDateTime.now());
        notif.setRead(false);

        notifications.addFirst(notif);

        // Keep only latest 50
        while (notifications.size() > MAX_NOTIFICATIONS) {
            notifications.removeLast();
        }
    }

    // Get all notifications
    public List<PortNotification> getAll() {
        return new ArrayList<>(notifications);
    }

    // Get unread count
    public long getUnreadCount() {
        return notifications.stream()
                .filter(n -> !n.isRead())
                .count();
    }

    // Mark all as read
    public void markAllRead() {
        notifications.forEach(n -> n.setRead(true));
    }

    // Mark one as read
    public void markRead(String id) {
        notifications.stream()
                .filter(n -> n.getId().equals(id))
                .findFirst()
                .ifPresent(n -> n.setRead(true));
    }

    // Clear all
    public void clearAll() {
        notifications.clear();
    }

    // ── Notification model ────────────────────────────────────────
    public static class PortNotification {

        private String id;
        private String userEmail;
        private String userName;
        private String host;
        private List<Integer> highRiskPorts;
        private LocalDateTime timestamp;
        private boolean read;

        public String getId() {
            return id;
        }

        public void setId(String id) {
            this.id = id;
        }

        public String getUserEmail() {
            return userEmail;
        }

        public void setUserEmail(String v) {
            this.userEmail = v;
        }

        public String getUserName() {
            return userName;
        }

        public void setUserName(String v) {
            this.userName = v;
        }

        public String getHost() {
            return host;
        }

        public void setHost(String v) {
            this.host = v;
        }

        public List<Integer> getHighRiskPorts() {
            return highRiskPorts;
        }

        public void setHighRiskPorts(List<Integer> v) {
            this.highRiskPorts = v;
        }

        public LocalDateTime getTimestamp() {
            return timestamp;
        }

        public void setTimestamp(LocalDateTime v) {
            this.timestamp = v;
        }

        public boolean isRead() {
            return read;
        }

        public void setRead(boolean v) {
            this.read = v;
        }
    }
}
