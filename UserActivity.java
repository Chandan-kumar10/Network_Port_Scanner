package com.chandan.portscanner;

import java.time.LocalDateTime;

public class UserActivity {

    private String userName;
    private String userEmail;
    private String ipAddress;
    private String city;
    private String country;
    private String countryFlag;
    private String browser;
    private String device;
    private String currentAction;
    private String lastScannedHost;
    private LocalDateTime lastSeen;
    private boolean online;

    public UserActivity() {
        this.lastSeen = LocalDateTime.now();
        this.online   = true;
    }

    // Getters & Setters
    public String getUserName()            { return userName; }
    public void setUserName(String v)      { this.userName = v; }

    public String getUserEmail()           { return userEmail; }
    public void setUserEmail(String v)     { this.userEmail = v; }

    public String getIpAddress()           { return ipAddress; }
    public void setIpAddress(String v)     { this.ipAddress = v; }

    public String getCity()                { return city; }
    public void setCity(String v)          { this.city = v; }

    public String getCountry()             { return country; }
    public void setCountry(String v)       { this.country = v; }

    public String getCountryFlag()         { return countryFlag; }
    public void setCountryFlag(String v)   { this.countryFlag = v; }

    public String getBrowser()             { return browser; }
    public void setBrowser(String v)       { this.browser = v; }

    public String getDevice()              { return device; }
    public void setDevice(String v)        { this.device = v; }

    public String getCurrentAction()       { return currentAction; }
    public void setCurrentAction(String v) { this.currentAction = v; }

    public String getLastScannedHost()     { return lastScannedHost; }
    public void setLastScannedHost(String v){ this.lastScannedHost = v; }

    public LocalDateTime getLastSeen()     { return lastSeen; }
    public void setLastSeen(LocalDateTime v){ this.lastSeen = v; }

    public boolean isOnline()              { return online; }
    public void setOnline(boolean v)       { this.online = v; }
}