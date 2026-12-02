package xyz.arrowstorm.vetlnk.core.model;

/**
 * Result of one local heuristic. {@code severity} is one of {@code info}, {@code low},
 * {@code medium} or {@code high}, as in the Python tool.
 */
public record HeuristicFinding(String name, boolean triggered, String detail, String severity) {

    public HeuristicFinding {
        detail = detail == null ? "" : detail;
        severity = severity == null ? "info" : severity;
    }

    public static HeuristicFinding clear(String name) {
        return new HeuristicFinding(name, false, "", "info");
    }

    public static HeuristicFinding hit(String name, String detail, String severity) {
        return new HeuristicFinding(name, true, detail, severity);
    }
}
