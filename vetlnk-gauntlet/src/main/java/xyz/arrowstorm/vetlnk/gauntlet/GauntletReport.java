package xyz.arrowstorm.vetlnk.gauntlet;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import xyz.arrowstorm.vetlnk.core.model.HeuristicFinding;
import xyz.arrowstorm.vetlnk.core.model.RiskLevel;

/**
 * The parts of a Gauntlet {@code findings.json} that this project reads, plus the mapping into
 * vetlnk's own report types ({@link HeuristicFinding} and {@link RiskLevel}).
 *
 * @param complete {@code true}/{@code false} as written by Gauntlet 0.2.0 or later; {@code null}
 *                 when the file predates the field
 */
public record GauntletReport(
        String name,
        String target,
        String mode,
        String version,
        String started,
        String duration,
        String config,
        Boolean complete,
        List<String> failedStages,
        List<String> incomplete,
        List<Stage> stages,
        Map<String, Integer> summary,
        int accepted,
        List<String> warnings,
        List<String> notes,
        List<Finding> findings) {

    /** Gauntlet severities, most severe first. */
    public static final List<String> SEVERITIES = List.of("critical", "high", "medium", "low", "info");

    private static final ObjectMapper JSON = new ObjectMapper();

    public GauntletReport {
        failedStages = List.copyOf(failedStages);
        incomplete = List.copyOf(incomplete);
        stages = List.copyOf(stages);
        summary = Map.copyOf(summary);
        warnings = List.copyOf(warnings);
        notes = List.copyOf(notes);
        findings = List.copyOf(findings);
    }

    /** One stage's outcome: {@code ok}, {@code skipped} or {@code failed}. */
    public record Stage(String name, String status, int findings, String error) {
    }

    /** One finding, in Gauntlet's common finding shape. {@code accepted} is the accept-rule reason, or empty. */
    public record Finding(String tool, String category, String severity, String rule, String title, String path,
                          Integer line, String detail, String url, String accepted, String fingerprint) {

        public boolean isOpen() {
            return accepted == null || accepted.isEmpty();
        }

        /** {@code path:line}, {@code path}, or empty. */
        public String location() {
            if (path == null || path.isEmpty()) {
                return "";
            }
            return line == null ? path : path + ":" + line;
        }
    }

    public static GauntletReport read(Path findingsJson) throws IOException {
        return parse(JSON.readTree(findingsJson.toFile()));
    }

    public static GauntletReport parse(JsonNode doc) {
        if (doc == null || !doc.isObject()) {
            throw new IllegalArgumentException("findings.json is not a JSON object");
        }
        JsonNode meta = doc.path("meta");
        List<Stage> stages = new ArrayList<>();
        for (JsonNode s : doc.path("stages")) {
            stages.add(new Stage(text(s, "name"), text(s, "status"), s.path("findings").asInt(0), text(s, "error")));
        }
        Map<String, Integer> summary = new LinkedHashMap<>();
        for (String sev : SEVERITIES) {
            summary.put(sev, doc.path("summary").path(sev).asInt(0));
        }
        List<Finding> findings = new ArrayList<>();
        for (JsonNode f : doc.path("findings")) {
            JsonNode line = f.path("line");
            findings.add(new Finding(text(f, "tool"), text(f, "category"),
                    text(f, "severity").toLowerCase(Locale.ROOT), text(f, "rule"), text(f, "title"), text(f, "path"),
                    line.canConvertToInt() && !line.isNull() ? line.asInt() : null, text(f, "detail"), text(f, "url"),
                    text(f, "accepted"), text(f, "fingerprint")));
        }
        JsonNode completeNode = doc.get("complete");
        Boolean complete = completeNode != null && completeNode.isBoolean() ? completeNode.asBoolean() : null;
        List<String> failed = strings(doc.path("failed_stages"));
        if (!doc.has("failed_stages")) {
            for (Stage s : stages) {
                if ("failed".equals(s.status())) {
                    failed.add(s.name());
                }
            }
        }
        return new GauntletReport(text(meta, "name"), text(meta, "target"), text(meta, "mode"), text(meta, "version"),
                text(meta, "started"), text(meta, "duration"), text(meta, "config"), complete, failed,
                strings(doc.path("incomplete")), stages, summary, doc.path("accepted").asInt(0),
                strings(doc.path("warnings")), strings(doc.path("notes")), findings);
    }

    /** Findings not covered by an accept rule, in the file's order (Gauntlet sorts most severe first). */
    public List<Finding> openFindings() {
        return findings.stream().filter(Finding::isOpen).toList();
    }

    /**
     * Whether the scan covered everything it set out to: Gauntlet's own {@code complete} flag when
     * present; for files without it, whether no stage failed.
     */
    public boolean coverageComplete() {
        return complete != null ? complete : failedStages.isEmpty() && incomplete.isEmpty();
    }

    /**
     * Overall rating on vetlnk's scale, from open findings only: any critical or high is
     * {@code High Risk}, medium is {@code Suspicious}, low is {@code Low Risk}. With no open
     * findings at low or above, a complete scan is {@code Clean} and an incomplete one
     * {@code Unknown}, because uncovered ground is not evidence of safety.
     */
    public RiskLevel riskLevel() {
        boolean high = false;
        boolean medium = false;
        boolean low = false;
        for (Finding f : openFindings()) {
            switch (f.severity()) {
                case "critical", "high" -> high = true;
                case "medium" -> medium = true;
                case "low" -> low = true;
                default -> {
                }
            }
        }
        if (high) {
            return RiskLevel.HIGH;
        }
        if (medium) {
            return RiskLevel.SUSPICIOUS;
        }
        if (low) {
            return RiskLevel.LOW;
        }
        return coverageComplete() ? RiskLevel.CLEAN : RiskLevel.UNKNOWN;
    }

    /**
     * Open findings as vetlnk heuristic findings. vetlnk has no {@code critical} severity, so
     * critical maps to {@code high} and the detail starts with {@code "critical: "}.
     */
    public List<HeuristicFinding> toHeuristicFindings() {
        List<HeuristicFinding> out = new ArrayList<>();
        for (Finding f : openFindings()) {
            String severity = switch (f.severity()) {
                case "critical", "high" -> "high";
                case "medium" -> "medium";
                case "low" -> "low";
                default -> "info";
            };
            StringBuilder detail = new StringBuilder();
            if ("critical".equals(f.severity())) {
                detail.append("critical: ");
            }
            detail.append(f.title());
            if (!f.location().isEmpty()) {
                detail.append(" (").append(f.location()).append(')');
            }
            out.add(HeuristicFinding.hit("gauntlet:" + f.tool() + ":" + f.rule(), detail.toString(), severity));
        }
        return out;
    }

    private static String text(JsonNode node, String field) {
        JsonNode v = node.get(field);
        return v == null || v.isNull() ? "" : v.asText();
    }

    private static List<String> strings(JsonNode array) {
        List<String> out = new ArrayList<>();
        for (JsonNode v : array) {
            out.add(v.asText());
        }
        return out;
    }
}
