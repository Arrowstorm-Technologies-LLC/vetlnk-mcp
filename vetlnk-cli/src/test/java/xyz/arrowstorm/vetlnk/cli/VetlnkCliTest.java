package xyz.arrowstorm.vetlnk.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;
import xyz.arrowstorm.vetlnk.core.check.RiskSynthesizer;
import xyz.arrowstorm.vetlnk.core.model.FileInfo;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;

/**
 * Covers the scan command. The Python tool's CLI tests are mostly about the interactive
 * detonation prompt, which is not ported; the equivalent here is that a found file never
 * triggers a prompt or any detonation attempt.
 */
class VetlnkCliTest {

    private final List<String> scanned = new ArrayList<>();
    private final StringWriter out = new StringWriter();
    private final StringWriter err = new StringWriter();

    private static ScanResult fakeResult(String url, boolean withFile) {
        ScanResult result = new ScanResult(url);
        if (withFile) {
            result.setFileInfo(new FileInfo("payload.exe", "application/octet-stream", 1024L,
                    "Windows PE executable (.exe/.dll/.scr/.com)", null, false, null, null));
        }
        RiskSynthesizer.synthesize(result);
        return result;
    }

    private int run(boolean withFile, String... args) {
        CommandLine cli = VetlnkCli.commandLine(url -> {
            scanned.add(url);
            return fakeResult(url, withFile);
        });
        cli.setOut(new PrintWriter(out));
        cli.setErr(new PrintWriter(err));
        return cli.execute(args);
    }

    @Test
    void scansEachCommaSeparatedUrl() {
        assertEquals(0, run(false, "scan", "https://a.example, https://b.example,,"));
        assertEquals(List.of("https://a.example", "https://b.example"), scanned);
    }

    @Test
    void noUrlsIsExitCodeOne() {
        assertEquals(1, run(false, "scan", " , "));
        assertTrue(err.toString().contains("No URLs provided."));
    }

    @Test
    void missingArgumentIsAUsageError() {
        assertEquals(2, run(false, "scan"));
    }

    @Test
    void foundFileIsReportedWithoutPromptOrDetonation() {
        assertEquals(0, run(true, "scan", "https://example.com/file.exe"));
        String output = out.toString().toLowerCase();
        assertTrue(output.contains("payload.exe"));
        assertFalse(output.contains("detonat"));
    }

    @Test
    void writesJsonAndMarkdownReports(@TempDir Path tmp) throws Exception {
        Path json = tmp.resolve("r.json");
        Path md = tmp.resolve("r.md");
        assertEquals(0, run(false, "scan", "https://example.com/", "--json", json.toString(), "--markdown", md.toString()));
        JsonNode payload = new ObjectMapper().readTree(Files.readString(json));
        assertEquals("https://example.com/", payload.get(0).get("input_url").asText());
        assertTrue(Files.readString(md).startsWith("# vetlnk report"));
    }

    @Test
    void offlineModeNeverCallsTheNetworkScanner() {
        assertEquals(0, run(false, "scan", "--offline", "https://paypa1.tk/"));
        assertTrue(scanned.isEmpty());
        assertTrue(out.toString().contains("typosquat"));
    }
}
