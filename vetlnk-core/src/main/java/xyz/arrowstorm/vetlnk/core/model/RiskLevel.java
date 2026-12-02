package xyz.arrowstorm.vetlnk.core.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/** Overall rating for one scanned link. The string values match the Python tool exactly. */
public enum RiskLevel {
    CLEAN("Clean"),
    LOW("Low Risk"),
    SUSPICIOUS("Suspicious"),
    HIGH("High Risk"),
    UNKNOWN("Unknown");

    private final String value;

    RiskLevel(String value) {
        this.value = value;
    }

    @JsonValue
    public String value() {
        return value;
    }

    @JsonCreator
    public static RiskLevel fromValue(String value) {
        for (RiskLevel level : values()) {
            if (level.value.equals(value)) {
                return level;
            }
        }
        throw new IllegalArgumentException("Unknown risk level: " + value);
    }

    @Override
    public String toString() {
        return value;
    }
}
