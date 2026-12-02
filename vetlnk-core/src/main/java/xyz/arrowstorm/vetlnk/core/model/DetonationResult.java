package xyz.arrowstorm.vetlnk.core.model;

import java.util.Map;

/**
 * Detonation outcome. Kept for schema compatibility with the Python tool's JSON report and
 * risk rules; the Java port never performs detonation, so scans always leave it null.
 */
public record DetonationResult(
        boolean attempted, String backend, String verdict, Map<String, Object> details, String refusedReason) {

    public DetonationResult {
        details = details == null ? Map.of() : details;
    }
}
