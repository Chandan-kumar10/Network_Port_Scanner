package com.chandan.portscanner;

import org.springframework.stereotype.Service;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.*;
import java.util.concurrent.*;

@Service
public class PortScannerService {

    private static final int TIMEOUT_MS = 200;
    private static final int THREAD_POOL_SIZE = 100;

    private static final Map<Integer, String> PORT_SERVICES = new HashMap<>();

    static {
        PORT_SERVICES.put(21, "FTP");
        PORT_SERVICES.put(22, "SSH");
        PORT_SERVICES.put(23, "Telnet");
        PORT_SERVICES.put(25, "SMTP");
        PORT_SERVICES.put(53, "DNS");
        PORT_SERVICES.put(80, "HTTP");
        PORT_SERVICES.put(110, "POP3");
        PORT_SERVICES.put(135, "RPC");
        PORT_SERVICES.put(139, "NetBIOS");
        PORT_SERVICES.put(143, "IMAP");
        PORT_SERVICES.put(443, "HTTPS");
        PORT_SERVICES.put(445, "SMB");
        PORT_SERVICES.put(3306, "MySQL");
        PORT_SERVICES.put(3389, "RDP");
        PORT_SERVICES.put(5432, "PostgreSQL");
        PORT_SERVICES.put(6379, "Redis");
        PORT_SERVICES.put(8080, "HTTP-Alt");
        PORT_SERVICES.put(8443, "HTTPS-Alt");
        PORT_SERVICES.put(27017, "MongoDB");
    }

    public ScanResult scan(String host, int startPort, int endPort) {
        List<Integer> openPorts = new ArrayList<>();
        Map<Integer, String> portServices = new LinkedHashMap<>();

        ExecutorService executor = Executors.newFixedThreadPool(THREAD_POOL_SIZE);
        List<Future<Integer>> futures = new ArrayList<>();

        for (int port = startPort; port <= endPort; port++) {
            final int p = port;
            futures.add(executor.submit(() -> isPortOpen(host, p) ? p : -1));
        }

        for (Future<Integer> future : futures) {
            try {
                int result = future.get();
                if (result != -1) {
                    openPorts.add(result);
                    portServices.put(result, PORT_SERVICES.getOrDefault(result, "Unknown"));
                }
            } catch (Exception ignored) {
            }
        }

        executor.shutdown();
        return new ScanResult(host, startPort, endPort, openPorts, portServices, 0);
    }

    private boolean isPortOpen(String host, int port) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), TIMEOUT_MS);
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
