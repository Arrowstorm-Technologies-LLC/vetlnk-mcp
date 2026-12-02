package xyz.arrowstorm.vetlnk.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import xyz.arrowstorm.vetlnk.core.spi.PluginRegistry;
import xyz.arrowstorm.vetlnk.gauntlet.GauntletLocator;
import xyz.arrowstorm.vetlnk.gauntlet.GauntletRunner;

class GauntletToolsTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @TempDir
    Path tmp;

    private GauntletTools tools(Path exe) {
        Map<String, String> env = exe == null
                ? Map.of("PATH", tmp.toString())
                : Map.of(GauntletLocator.BIN_ENV, exe.toString(), "PATH", "/nonexistent");
        return new GauntletTools(new GauntletLocator(env), new GauntletRunner(tmp.resolve("runs"), Duration.ofSeconds(2)),
                Duration.ofSeconds(60));
    }

    private Path target() throws Exception {
        Path t = Files.createDirectories(tmp.resolve("sample"));
        Files.writeString(t.resolve("app.py"), "print('hi')\n");
        return t;
    }

    private static CallToolRequest call(String name, Map<String, Object> args) {
        return CallToolRequest.builder(name).arguments(args).build();
    }

    private static String text(CallToolResult result, int index) {
        return ((TextContent) result.content().get(index)).text();
    }

    @Test
    void notInstalledIsAClearErrorAndLinkToolsKeepWorking() throws Exception {
        GauntletTools gauntlet = tools(null);
        CallToolResult scan = gauntlet.scan(call("gauntlet_scan", Map.of("path", target().toString())));
        assertTrue(scan.isError());
        assertTrue(text(scan, 0).startsWith("Gauntlet is not installed"), text(scan, 0));
        CallToolResult runs = gauntlet.runs(call("gauntlet_runs", Map.of()));
        assertTrue(runs.isError());
        assertTrue(text(runs, 0).contains("not installed"));

        VetlnkTools link = new VetlnkTools(url -> {
            throw new AssertionError("not used");
        }, PluginRegistry.empty(), Duration.ofSeconds(5), () -> List.of(gauntlet.scannerEntry()));
        assertFalse(link.checkOffline(call("check_link_offline", Map.of("url", "https://paypa1-secure.tk/"))).isError());
        JsonNode scanners = JSON.readTree(text(link.listScanners(), 0));
        assertEquals("gauntlet", scanners.get("external").get(0).get("id").asText());
        assertFalse(scanners.get("external").get(0).get("available").asBoolean());
    }

    @Test
    void completeScanReturnsSummaryAndStructuredResult() throws Exception {
        Path exe = FakeGauntletScripts.exiting(tmp, FakeGauntletScripts.WITH_FINDINGS, 1);
        GauntletTools gauntlet = tools(exe);
        CallToolResult result = gauntlet.scan(call("gauntlet_scan",
                Map.of("path", target().toString(), "fail_on", "high", "only", List.of("trivy", "semgrep"))));

        assertFalse(result.isError(), text(result, 0));
        String summary = text(result, 0);
        assertTrue(summary.startsWith("Gauntlet scan of " + target().toRealPath() + ": COMPLETE (exit 1)"), summary);
        assertTrue(summary.contains("Risk (vetlnk scale): High Risk"));
        assertTrue(summary.contains("- [CRITICAL] trivy: pyyaml 5.3: arbitrary code execution (requirements.txt)"));
        assertTrue(summary.contains("Skipped stages: capa"));
        JsonNode json = JSON.readTree(text(result, 1));
        assertTrue(json.get("complete").asBoolean());
        assertEquals(1, json.get("exit_code").asInt());
        assertTrue(json.get("exit_meaning").asText().startsWith("1:"));
        assertEquals("High Risk", json.get("risk_level").asText());
        assertEquals(2, json.get("findings").size());
        assertFalse(json.get("findings_truncated").asBoolean());
        assertFalse(json.has("output_tail"));
        Path runDir = Path.of(json.get("run_dir").asText());
        assertEquals(List.of("scan", target().toRealPath().toString(), "--out", runDir.toString(),
                "--only", "trivy,semgrep", "--fail-on", "high"), Files.readAllLines(runDir.resolve("args.txt")));
        assertTrue(Files.isRegularFile(Path.of(json.get("findings_json").asText())));

        CallToolResult capped = gauntlet.scan(call("gauntlet_scan", Map.of("path", target().toString(), "max_findings", 1)));
        JsonNode cappedJson = JSON.readTree(text(capped, 1));
        assertEquals(1, cappedJson.get("findings").size());
        assertTrue(cappedJson.get("findings_truncated").asBoolean());
        assertEquals(2, cappedJson.get("open_findings").asInt());
    }

    @Test
    void incompleteScanIsFlaggedAndShowsWhatWasMissed() throws Exception {
        Path exe = FakeGauntletScripts.exiting(tmp, FakeGauntletScripts.INCOMPLETE, 3);
        CallToolResult result = tools(exe).scan(call("gauntlet_scan", Map.of("path", target().toString())));

        assertFalse(result.isError());
        String summary = text(result, 0);
        assertTrue(summary.contains(": INCOMPLETE: findings cover only part of the target (exit 3)"), summary);
        assertTrue(summary.contains("Risk (vetlnk scale): Unknown"));
        assertTrue(summary.contains("Failed stages: sonar"));
        assertTrue(summary.contains("Not covered: gitleaks: 1 file(s) over 20 MB not scanned"));
        assertTrue(summary.contains("accepted by config: 2"));
        assertTrue(summary.contains("Config used: /x/sample/.gauntlet.toml"));
        JsonNode json = JSON.readTree(text(result, 1));
        assertFalse(json.get("complete").asBoolean());
        assertEquals("server down", json.get("stages").get(0).get("error").asText());
        assertTrue(json.get("output_tail").toString().contains("fake gauntlet scanning"));
    }

    @Test
    void noReportIsAToolErrorWithTheExitMeaning() throws Exception {
        Path exe = FakeGauntletScripts.exiting(tmp, null, 2);
        CallToolResult result = tools(exe).scan(call("gauntlet_scan", Map.of("path", target().toString())));
        assertTrue(result.isError());
        assertTrue(text(result, 0).contains("FAILED (exit 2); no findings.json was written"), text(result, 0));
        assertTrue(text(result, 0).contains("usage, configuration or setup error"));
    }

    @Test
    void timeoutIsReportedAndStopsTheScan() throws Exception {
        Path exe = FakeGauntletScripts.sleeping(tmp, 120, FakeGauntletScripts.WITH_FINDINGS);
        long start = System.nanoTime();
        CallToolResult result = tools(exe).scan(call("gauntlet_scan",
                Map.of("path", target().toString(), "timeout_seconds", 1)));
        assertTrue(Duration.ofNanos(System.nanoTime() - start).toSeconds() < 15);
        assertTrue(result.isError());
        assertTrue(text(result, 0).contains("TIMED OUT after 1 s"), text(result, 0));
        JsonNode json = JSON.readTree(text(result, 1));
        assertEquals("timed_out", json.get("status").asText());
        assertFalse(json.get("complete").asBoolean());
        assertTrue(json.get("exit_code").isNull());
    }

    @Test
    void badArgumentsNeverReachGauntlet() throws Exception {
        Path exe = FakeGauntletScripts.exiting(tmp, FakeGauntletScripts.WITH_FINDINGS, 0);
        GauntletTools gauntlet = tools(exe);
        String dir = target().toString();
        List<Map<String, Object>> bad = List.of(
                Map.of(),
                Map.of("path", "relative/dir"),
                Map.of("path", "--help"),
                Map.of("path", 42),
                Map.of("path", dir, "only", List.of("semgrep; rm -rf ~")),
                Map.of("path", dir, "skip", "sonar"),
                Map.of("path", dir, "fail_on", "everything"),
                Map.of("path", dir, "deep", "yes"),
                Map.of("path", dir, "timeout_seconds", 999_999),
                Map.of("path", dir, "timeout_seconds", 1.5),
                Map.of("path", dir, "max_findings", -1));
        for (Map<String, Object> args : bad) {
            CallToolResult result = gauntlet.scan(call("gauntlet_scan", args));
            assertTrue(result.isError(), args.toString());
        }
        assertFalse(Files.exists(tmp.resolve("runs")), "gauntlet must not have run");
    }

    @Test
    void runsListsTheServersOwnScans() throws Exception {
        Path exe = FakeGauntletScripts.exiting(tmp, FakeGauntletScripts.WITH_FINDINGS, 0);
        GauntletTools gauntlet = tools(exe);
        JsonNode scan = JSON.readTree(text(gauntlet.scan(call("gauntlet_scan", Map.of("path", target().toString()))), 1));

        CallToolResult runs = gauntlet.runs(call("gauntlet_runs", Map.of("name", "sample", "limit", 5)));
        assertFalse(runs.isError());
        assertTrue(text(runs, 0).startsWith("1 run in "), text(runs, 0));
        JsonNode list = JSON.readTree(text(runs, 1)).get("runs");
        assertEquals(1, list.size());
        assertEquals(scan.get("run_dir").asText(), list.get(0).get("run_dir").asText());
        assertEquals("High Risk", list.get(0).get("risk_level").asText());
        assertTrue(list.get(0).get("complete").asBoolean());

        assertTrue(gauntlet.runs(call("gauntlet_runs", Map.of("name", "../etc"))).isError());
        assertTrue(gauntlet.runs(call("gauntlet_runs", Map.of("limit", 0))).isError());
    }
}
