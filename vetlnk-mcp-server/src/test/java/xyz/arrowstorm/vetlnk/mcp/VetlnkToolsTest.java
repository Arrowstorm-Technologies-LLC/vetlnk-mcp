package xyz.arrowstorm.vetlnk.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import xyz.arrowstorm.vetlnk.core.check.RiskSynthesizer;
import xyz.arrowstorm.vetlnk.core.model.DnsblResult;
import xyz.arrowstorm.vetlnk.core.model.Hop;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;
import xyz.arrowstorm.vetlnk.core.spi.PluginRegistry;

class VetlnkToolsTest {

    private static ScanResult listedResult(String url) {
        ScanResult result = new ScanResult(url);
        result.setFinalUrl(url);
        result.setHops(List.of(Hop.of(url, 200)));
        result.setDnsblResults(List.of(new DnsblResult("dbl.spamhaus.org", true, "127.0.1.4", null)));
        RiskSynthesizer.synthesize(result);
        return result;
    }

    private static CallToolRequest call(String name, Map<String, Object> args) {
        return CallToolRequest.builder(name).arguments(args).build();
    }

    private static String text(CallToolResult result, int index) {
        return ((TextContent) result.content().get(index)).text();
    }

    @Test
    void vetLinkReturnsSummaryThenFullJsonReport() throws Exception {
        VetlnkTools tools = new VetlnkTools(VetlnkToolsTest::listedResult, PluginRegistry.empty(), Duration.ofSeconds(5));

        CallToolResult result = tools.vetLink(call("vet_link", Map.of("url", "https://bad.example/")));

        assertFalse(result.isError());
        assertTrue(text(result, 0).startsWith("Risk: High Risk — https://bad.example/"));
        assertTrue(text(result, 0).contains("Listed on dbl.spamhaus.org (127.0.1.4)."));
        JsonNode report = new ObjectMapper().readTree(text(result, 1));
        assertEquals("High Risk", report.get("risk_level").asText());
        assertTrue(report.has("detonation"));
    }

    @Test
    void blankUrlIsAToolErrorNotAnException() {
        VetlnkTools tools = new VetlnkTools(url -> {
            throw new AssertionError("must not scan");
        }, PluginRegistry.empty(), Duration.ofSeconds(5));
        assertTrue(tools.vetLink(call("vet_link", Map.of("url", "  "))).isError());
        assertTrue(tools.checkOffline(call("check_link_offline", Map.of())).isError());
    }

    @Test
    void slowScanIsCutOffAtTheTimeout() {
        VetlnkTools tools = new VetlnkTools(url -> {
            try {
                Thread.sleep(10_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new ScanResult(url);
        }, PluginRegistry.empty(), Duration.ofMillis(200));

        long start = System.nanoTime();
        CallToolResult result = tools.vetLink(call("vet_link", Map.of("url", "https://slow.example/")));

        assertTrue(result.isError());
        assertTrue(text(result, 0).contains("did not finish within"));
        assertTrue((System.nanoTime() - start) / 1_000_000 < 5_000);
    }

    @Test
    void scannerExceptionIsReportedAsToolError() {
        VetlnkTools tools = new VetlnkTools(url -> {
            throw new IllegalStateException("boom");
        }, PluginRegistry.empty(), Duration.ofSeconds(5));
        CallToolResult result = tools.vetLink(call("vet_link", Map.of("url", "https://x.example/")));
        assertTrue(result.isError());
        assertTrue(text(result, 0).contains("boom"));
    }

    @Test
    void offlineCheckUsesNoScanner() {
        VetlnkTools tools = new VetlnkTools(url -> {
            throw new AssertionError("offline check must not use the network scanner");
        }, PluginRegistry.empty(), Duration.ofSeconds(5));
        CallToolResult result = tools.checkOffline(call("check_link_offline", Map.of("url", "https://paypa1-secure.tk/")));
        assertFalse(result.isError());
        assertTrue(text(result, 0).startsWith("Risk: Low Risk"));
    }

    @Test
    void listScannersShowsBuiltInsAndLoadedPlugins() throws Exception {
        VetlnkTools tools = new VetlnkTools(url -> null, PluginRegistry.loadDefault(), Duration.ofSeconds(5));
        JsonNode payload = new ObjectMapper().readTree(text(tools.listScanners(), 0));
        assertEquals(6, payload.get("built_in").size());
        assertEquals("sample-plugin", payload.get("plugins").get(0).get("id").asText());
    }

    @Test
    void scanTimeoutConfiguration() {
        assertEquals(Duration.ofSeconds(120), VetlnkMcpServer.scanTimeout(null));
        assertEquals(Duration.ofSeconds(30), VetlnkMcpServer.scanTimeout(" 30 "));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () -> VetlnkMcpServer.scanTimeout("0"));
    }
}
