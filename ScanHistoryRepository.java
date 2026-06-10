package com.chandan.portscanner;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface ScanHistoryRepository extends JpaRepository<ScanHistory, Long> {

    // Get all scans for a user
    List<ScanHistory> findByUserEmailOrderByScannedAtDesc(String userEmail);

    // Count total scans
    long countByUserEmail(String userEmail);

    // Total open ports found
    @Query("SELECT COALESCE(SUM(s.openPortsCount),0) FROM ScanHistory s WHERE s.userEmail = :email")
    long sumOpenPortsByEmail(@Param("email") String email);

    // Total high risk found
    @Query("SELECT COALESCE(SUM(s.highRiskCount),0) FROM ScanHistory s WHERE s.userEmail = :email")
    long sumHighRiskByEmail(@Param("email") String email);

    // Most scanned host
    @Query("SELECT s.host FROM ScanHistory s WHERE s.userEmail = :email "
            + "GROUP BY s.host ORDER BY COUNT(s.host) DESC")
    List<String> findTopHostByEmail(@Param("email") String email);

    // Unique hosts count
    @Query("SELECT COUNT(DISTINCT s.host) FROM ScanHistory s WHERE s.userEmail = :email")
    long countDistinctHostsByEmail(@Param("email") String email);
}
