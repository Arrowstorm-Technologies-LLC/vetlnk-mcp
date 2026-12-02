package xyz.arrowstorm.vetlnk.mcp;

import com.fasterxml.jackson.core.JsonProcessingException;
import io.modelcontextprotocol.server.McpServerFeatures.SyncToolSpecification;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import io.modelcontextprotocol.spec.McpSchema.Tool;
import io.modelcontextprotocol.spec.McpSchema.ToolAnnotations;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import xyz.arrowstorm.vetlnk.core.report.Reports;
import xyz.arrowstorm.vetlnk.gauntlet.GauntletLocator;
import xyz.arrowstorm.vetlnk.gauntlet.GauntletOutcome;
import xyz.arrowstorm.vetlnk.gauntlet.GauntletReport;
import xyz.arrowstorm.vetlnk.gauntlet.GauntletRunner;
import xyz.arrowstorm.vetlnk.gauntlet.GauntletRuns;
import xyz.arrowstorm.vetlnk.gauntlet.GauntletScanRequest;

/**
 * MCP tools that drive the external Gauntlet security-scan pipeline: {@code gauntlet_scan} and
 * {@code gauntlet_runs}. When Gauntlet is not installed both return a tool error that says so;
 * the link tools are unaffected.
 */
public final class GauntletTools {

    public static final String GAUNTLET_SCAN = "gauntlet_scan";
    public static final String GAUNTLET_RUNS = "gauntlet_runs";

    static final String TIMEOUT_ENV = "VETLNK_MCP_GAUNTLET_TIMEOUT_SECONDS";
    static final int DEFAULT_TIMEOUT_SECONDS = 1800;
    static final int MAX_TIMEOUT_SECONDS = 7200;
    static final int DEFAULT_MAX_FINDINGS = 50;
    static final int MAX_FINDINGS_CAP = 500;
    static final int DEFAULT_RUNS_LIMIT = 20;
    static final int MAX_RUNS_LIMIT = 200;
    private static final int SUMMARY_FINDINGS = 10;
    private static final int DETAIL_CHARS = 500;
    private static final Pattern RUN_NAME = Pattern.compile("[A-Za-z0-9._-]{1,100}");

    private final GauntletLocator locator;
    private final GauntletRunner runner;
    private final Duration defaultTimeout;
    private final Duration maxTimeout;

    public GauntletTools(GauntletLocator locator, GauntletRunner runner, Duration defaultTimeout) {
        this.locator = locator;
        this.runner = runner;
        this.defaultTimeout = defaultTimeout;
        this.maxTimeout = Duration.ofSeconds(Math.max(MAX_TIMEOUT_SECONDS, defaultTimeout.toSeconds()));
    }

    /** Reads the executable, runs directory and default timeout from the environment. */
    public static GauntletTools createDefault(Map<String, String> env) {
        return new GauntletTools(new GauntletLocator(env),
                new GauntletRunner(GauntletRuns.defaultRunsDir(env), Duration.ofSeconds(10)),
                defaultTimeout(env.get(TIMEOUT_ENV)));
    }

    static Duration defaultTimeout(String configured) {
        if (configured == null || configured.isBlank()) {
            return Duration.ofSeconds(DEFAULT_TIMEOUT_SECONDS);
        }
        long seconds = Long.parseLong(configured.strip());
        if (seconds <= 0) {
            throw new IllegalArgumentException(TIMEOUT_ENV + " must be a positive number of seconds");
        }
        return Duration.ofSeconds(seconds);
    }

    public GauntletRunner runner() {
        return runner;
    }

    /** Entry for {@code list_scanners}. */
    Map<String, Object> scannerEntry() {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("id", "gauntlet");
        entry.put("description", "External security-scan pipeline (semgrep, SonarQube, trivy, gitleaks, binary "
                + "hardening, YARA, ClamAV, optional capa) for local directories and files; tools gauntlet_scan "
                + "and gauntlet_runs.");
        Optional<Path> exe = locator.find();
        entry.put("available", exe.isPresent());
        if (exe.isEmpty()) {
            entry.put("note", locator.notFoundMessage());
        }
        return entry;
    }

    public List<SyncToolSpecification> specifications() {
        Map<String, Object> stageList = Map.of("type", "array",
                "items", Map.of("type", "string", "enum", GauntletScanRequest.STAGES));
        Map<String, Object> scanProps = new LinkedHashMap<>();
        scanProps.put("path", Map.of("type", "string", "description",
                "Absolute path (or ~/...) of a project directory, build folder, or binary/installer/archive to scan."));
        scanProps.put("deep", Map.of("type", "boolean", "description", "Also run capa capability analysis (slow)."));
        scanProps.put("only", withDescription(stageList, "Run only these stages."));
        scanProps.put("skip", withDescription(stageList, "Skip these stages."));
        scanProps.put("fail_on", Map.of("type", "string", "enum", GauntletScanRequest.FAIL_ON, "description",
                "Exit 1 when an open finding is at or above this severity (default: the target's config, else none)."));
        scanProps.put("timeout_seconds", Map.of("type", "integer", "minimum", 1, "maximum", maxTimeout.toSeconds(),
                "description", "Stop the scan after this many seconds (default " + defaultTimeout.toSeconds() + ")."));
        scanProps.put("max_findings", Map.of("type", "integer", "minimum", 0, "maximum", MAX_FINDINGS_CAP,
                "description", "How many open findings, most severe first, to return inline (default "
                        + DEFAULT_MAX_FINDINGS + "); the full list is in findings.json."));
        Map<String, Object> scanSchema = Map.of("type", "object", "properties", scanProps,
                "required", List.of("path"), "additionalProperties", false);

        Map<String, Object> runsSchema = Map.of("type", "object", "properties", Map.of(
                        "name", Map.of("type", "string", "description",
                                "Only runs of this project name (letters, digits, '.', '_' and '-')."),
                        "limit", Map.of("type", "integer", "minimum", 1, "maximum", MAX_RUNS_LIMIT,
                                "description", "How many runs, newest first (default " + DEFAULT_RUNS_LIMIT + ").")),
                "additionalProperties", false);

        return List.of(
                SyncToolSpecification.builder()
                        .tool(Tool.builder(GAUNTLET_SCAN, scanSchema)
                                .title("Gauntlet security scan")
                                .description("Runs the Gauntlet security-scan pipeline (containerised semgrep, "
                                        + "SonarQube, trivy, gitleaks, binary hardening checks, YARA, ClamAV, and capa "
                                        + "with deep) on a local directory or file, and waits for it. Slow: usually "
                                        + "minutes. Requires the gauntlet command and podman or docker on this machine. "
                                        + "Returns whether the scan was complete, the exit code and its meaning, "
                                        + "counts by severity, a vetlnk risk level, the most severe open findings, "
                                        + "and where the full reports were written. An incomplete scan only covers "
                                        + "part of the target and must not be reported as clean.")
                                .annotations(new ToolAnnotations("Gauntlet security scan", false, false, false, true, null))
                                .build())
                        .callHandler((exchange, request) -> scan(request))
                        .build(),
                SyncToolSpecification.builder()
                        .tool(Tool.builder(GAUNTLET_RUNS, runsSchema)
                                .title("List Gauntlet runs")
                                .description("Lists past Gauntlet runs on this machine, newest first, from their "
                                        + "findings.json files: project, start time, completeness, counts by "
                                        + "severity and the run directory.")
                                .annotations(new ToolAnnotations("List Gauntlet runs", true, false, true, false, null))
                                .build())
                        .callHandler((exchange, request) -> runs(request))
                        .build());
    }

    CallToolResult scan(CallToolRequest request) {
        Map<String, Object> args = request.arguments() == null ? Map.of() : request.arguments();
        Optional<Path> exe = locator.find();
        if (exe.isEmpty()) {
            return error(locator.notFoundMessage());
        }
        GauntletScanRequest scan;
        int maxFindings;
        try {
            Object rawPath = args.get("path");
            if (rawPath != null && !(rawPath instanceof String)) {
                throw new IllegalArgumentException("Argument 'path' must be a string.");
            }
            Long timeout = integer(args, "timeout_seconds");
            Long max = integer(args, "max_findings");
            if (max != null && (max < 0 || max > MAX_FINDINGS_CAP)) {
                throw new IllegalArgumentException("max_findings must be between 0 and " + MAX_FINDINGS_CAP + ".");
            }
            maxFindings = max == null ? DEFAULT_MAX_FINDINGS : max.intValue();
            scan = GauntletScanRequest.of((String) rawPath, bool(args, "deep"), stringList(args, "only"),
                    stringList(args, "skip"), string(args, "fail_on"),
                    timeout == null ? defaultTimeout : Duration.ofSeconds(timeout), maxTimeout);
        } catch (IllegalArgumentException e) {
            return error(e.getMessage());
        }
        GauntletOutcome outcome;
        try {
            outcome = runner.scan(exe.get(), scan);
        } catch (GauntletRunner.BusyException e) {
            return error(e.getMessage());
        } catch (IOException e) {
            return error("Could not start gauntlet (" + exe.get() + "): " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return error("The gauntlet scan was interrupted and stopped.");
        }
        Map<String, Object> payload = outcomePayload(scan, outcome, maxFindings);
        return result(scanSummary(scan, outcome), payload, outcome.report() == null);
    }

    CallToolResult runs(CallToolRequest request) {
        Map<String, Object> args = request.arguments() == null ? Map.of() : request.arguments();
        if (locator.find().isEmpty()) {
            return error(locator.notFoundMessage());
        }
        String name;
        int limit;
        try {
            name = string(args, "name");
            if (name != null && !RUN_NAME.matcher(name).matches()) {
                throw new IllegalArgumentException("name may contain only letters, digits, '.', '_' and '-'.");
            }
            Long l = integer(args, "limit");
            if (l != null && (l < 1 || l > MAX_RUNS_LIMIT)) {
                throw new IllegalArgumentException("limit must be between 1 and " + MAX_RUNS_LIMIT + ".");
            }
            limit = l == null ? DEFAULT_RUNS_LIMIT : l.intValue();
        } catch (IllegalArgumentException e) {
            return error(e.getMessage());
        }
        List<GauntletRuns.Run> runs;
        try {
            runs = GauntletRuns.list(runner.runsDir(), name, limit);
        } catch (IOException e) {
            return error("Could not read " + runner.runsDir() + ": " + e.getMessage());
        }
        List<Map<String, Object>> list = new ArrayList<>();
        StringBuilder text = new StringBuilder();
        text.append(runs.size()).append(runs.size() == 1 ? " run" : " runs").append(" in ").append(runner.runsDir())
                .append(name == null ? "" : " for " + name).append(", newest first");
        for (GauntletRuns.Run run : runs) {
            Map<String, Object> entry = new LinkedHashMap<>();
            GauntletReport r = run.report();
            entry.put("run_dir", run.runDir().toString());
            entry.put("modified", run.modified().toString());
            if (r == null) {
                entry.put("error", run.error());
                text.append("\n- ").append(run.runDir()).append(": ").append(run.error());
            } else {
                entry.put("name", r.name());
                entry.put("started", r.started());
                entry.put("target", r.target());
                entry.put("gauntlet_version", r.version());
                entry.put("complete", r.coverageComplete());
                entry.put("summary", r.summary());
                entry.put("accepted", r.accepted());
                entry.put("failed_stages", r.failedStages());
                entry.put("risk_level", r.riskLevel().value());
                text.append("\n- ").append(r.started()).append("  ").append(r.name()).append("  ")
                        .append(r.coverageComplete() ? "complete" : "INCOMPLETE").append("  ")
                        .append(counts(r.summary())).append("  ").append(run.runDir());
            }
            list.add(entry);
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("runs_dir", runner.runsDir().toString());
        payload.put("runs", list);
        return result(text.toString(), payload, false);
    }

    static Map<String, Object> outcomePayload(GauntletScanRequest scan, GauntletOutcome outcome, int maxFindings) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("status", outcome.status() == GauntletOutcome.Status.TIMED_OUT ? "timed_out" : "exited");
        p.put("complete", outcome.complete());
        p.put("exit_code", outcome.exitCode());
        p.put("exit_meaning", outcome.exitMeaning());
        p.put("target", scan.target().toString());
        p.put("run_dir", outcome.runDir().toString());
        p.put("elapsed_seconds", outcome.elapsed().toSeconds());
        GauntletReport r = outcome.report();
        if (r != null) {
            p.put("findings_json", outcome.runDir().resolve("findings.json").toString());
            p.put("report_html", outcome.runDir().resolve("report.html").toString());
            p.put("name", r.name());
            p.put("gauntlet_version", r.version());
            p.put("mode", r.mode());
            p.put("config", r.config());
            p.put("risk_level", r.riskLevel().value());
            p.put("summary", r.summary());
            p.put("accepted", r.accepted());
            p.put("failed_stages", r.failedStages());
            p.put("incomplete", r.incomplete());
            List<Map<String, Object>> stages = new ArrayList<>();
            for (GauntletReport.Stage s : r.stages()) {
                Map<String, Object> st = new LinkedHashMap<>();
                st.put("name", s.name());
                st.put("status", s.status());
                st.put("findings", s.findings());
                if (!s.error().isEmpty()) {
                    st.put("error", s.error());
                }
                stages.add(st);
            }
            p.put("stages", stages);
            p.put("warnings", r.warnings());
            p.put("notes", r.notes());
            List<GauntletReport.Finding> open = r.openFindings();
            p.put("open_findings", open.size());
            List<Map<String, Object>> shown = new ArrayList<>();
            for (GauntletReport.Finding f : open.subList(0, Math.min(maxFindings, open.size()))) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("severity", f.severity());
                m.put("tool", f.tool());
                m.put("category", f.category());
                m.put("rule", f.rule());
                m.put("title", f.title());
                m.put("location", f.location());
                m.put("detail", f.detail().length() > DETAIL_CHARS ? f.detail().substring(0, DETAIL_CHARS) + "…" : f.detail());
                if (!f.url().isEmpty()) {
                    m.put("url", f.url());
                }
                shown.add(m);
            }
            p.put("findings", shown);
            p.put("findings_truncated", open.size() > shown.size());
        }
        if (r == null || !outcome.complete()) {
            p.put("output_tail", outcome.outputTail());
        }
        return p;
    }

    static String scanSummary(GauntletScanRequest scan, GauntletOutcome outcome) {
        StringBuilder sb = new StringBuilder();
        GauntletReport r = outcome.report();
        String state;
        if (outcome.status() == GauntletOutcome.Status.TIMED_OUT) {
            state = "TIMED OUT after " + scan.timeout().toSeconds() + " s; the scan was stopped and produced no report";
        } else if (r == null) {
            state = "FAILED (exit " + outcome.exitCode() + "); no findings.json was written";
        } else {
            state = (outcome.complete() ? "COMPLETE" : "INCOMPLETE: findings cover only part of the target")
                    + " (exit " + outcome.exitCode() + ")";
        }
        sb.append("Gauntlet scan of ").append(scan.target()).append(": ").append(state).append('\n');
        sb.append("Exit code meaning: ").append(outcome.exitMeaning()).append('\n');
        if (r != null) {
            sb.append("Risk (vetlnk scale): ").append(r.riskLevel().value()).append('\n');
            sb.append("Open findings by severity: ").append(counts(r.summary()))
                    .append("; accepted by config: ").append(r.accepted()).append('\n');
            if (!r.failedStages().isEmpty()) {
                sb.append("Failed stages: ").append(String.join(", ", r.failedStages())).append('\n');
            }
            for (String gap : r.incomplete()) {
                sb.append("Not covered: ").append(gap).append('\n');
            }
            List<String> skipped = r.stages().stream().filter(s -> "skipped".equals(s.status()))
                    .map(GauntletReport.Stage::name).toList();
            if (!skipped.isEmpty()) {
                sb.append("Skipped stages: ").append(String.join(", ", skipped)).append('\n');
            }
            if (!r.config().isEmpty()) {
                sb.append("Config used: ").append(r.config())
                        .append(" (a config can skip stages and accept findings)").append('\n');
            }
            List<GauntletReport.Finding> open = r.openFindings();
            if (!open.isEmpty()) {
                sb.append("Most severe open findings:\n");
                for (GauntletReport.Finding f : open.subList(0, Math.min(SUMMARY_FINDINGS, open.size()))) {
                    sb.append("- [").append(f.severity().toUpperCase(Locale.ROOT)).append("] ").append(f.tool())
                            .append(": ").append(f.title());
                    if (!f.location().isEmpty()) {
                        sb.append(" (").append(f.location()).append(')');
                    }
                    sb.append('\n');
                }
            }
            sb.append("Full findings: ").append(outcome.runDir().resolve("findings.json")).append('\n');
            sb.append("Report: ").append(outcome.runDir().resolve("report.html"));
        } else {
            sb.append("Run directory: ").append(outcome.runDir()).append('\n');
            List<String> tail = outcome.outputTail();
            if (!tail.isEmpty()) {
                sb.append("Last output:\n");
                tail.subList(Math.max(0, tail.size() - 8), tail.size()).forEach(l -> sb.append("  ").append(l).append('\n'));
            }
        }
        return sb.toString().stripTrailing();
    }

    private static String counts(Map<String, Integer> summary) {
        List<String> parts = new ArrayList<>();
        for (String sev : GauntletReport.SEVERITIES) {
            parts.add(sev + " " + summary.getOrDefault(sev, 0));
        }
        return String.join(", ", parts);
    }

    private static CallToolResult result(String summary, Map<String, Object> payload, boolean isError) {
        String json;
        try {
            json = Reports.mapper().writerWithDefaultPrettyPrinter().writeValueAsString(payload);
        } catch (JsonProcessingException e) {
            return error("Could not serialize the result: " + e.getOriginalMessage());
        }
        return CallToolResult.builder()
                .content(List.of(TextContent.builder(summary).build(), TextContent.builder(json).build()))
                .isError(isError)
                .build();
    }

    private static CallToolResult error(String message) {
        return CallToolResult.builder().content(List.of(TextContent.builder(message).build())).isError(true).build();
    }

    private static Map<String, Object> withDescription(Map<String, Object> schema, String description) {
        Map<String, Object> m = new LinkedHashMap<>(schema);
        m.put("description", description);
        return m;
    }

    private static boolean bool(Map<String, Object> args, String key) {
        Object v = args.get(key);
        if (v == null) {
            return false;
        }
        if (v instanceof Boolean b) {
            return b;
        }
        throw new IllegalArgumentException("Argument '" + key + "' must be true or false.");
    }

    private static String string(Map<String, Object> args, String key) {
        Object v = args.get(key);
        if (v == null) {
            return null;
        }
        if (v instanceof String s) {
            return s.isBlank() ? null : s.strip();
        }
        throw new IllegalArgumentException("Argument '" + key + "' must be a string.");
    }

    private static Long integer(Map<String, Object> args, String key) {
        Object v = args.get(key);
        if (v == null) {
            return null;
        }
        if (v instanceof Number n && n.doubleValue() == Math.rint(n.doubleValue())) {
            return n.longValue();
        }
        throw new IllegalArgumentException("Argument '" + key + "' must be a whole number.");
    }

    private static List<String> stringList(Map<String, Object> args, String key) {
        Object v = args.get(key);
        if (v == null) {
            return List.of();
        }
        if (v instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object o : list) {
                if (!(o instanceof String s)) {
                    throw new IllegalArgumentException("Argument '" + key + "' must be a list of stage names.");
                }
                out.add(s);
            }
            return out;
        }
        throw new IllegalArgumentException("Argument '" + key + "' must be a list of stage names.");
    }
}
