package xyz.arrowstorm.vetlnk.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.transport.StdioServerTransportProvider;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;
import xyz.arrowstorm.vetlnk.core.spi.PluginRegistry;
import xyz.arrowstorm.vetlnk.gauntlet.GauntletLocator;
import xyz.arrowstorm.vetlnk.gauntlet.GauntletRunner;

/** The Gauntlet tools over the real SDK stdio transport, including that a slow scan does not block other requests. */
class GauntletProtocolTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @TempDir
    Path tmp;

    private OutputStream toServer;
    private final BlockingQueue<JsonNode> fromServer = new LinkedBlockingQueue<>();
    private McpSyncServer server;

    private void start(Path exe) throws Exception {
        PipedInputStream serverIn = new PipedInputStream(1 << 16);
        toServer = new PipedOutputStream(serverIn);
        PipedInputStream clientIn = new PipedInputStream(1 << 16);
        PipedOutputStream serverOut = new PipedOutputStream(clientIn);

        GauntletTools gauntlet = new GauntletTools(
                new GauntletLocator(Map.of(GauntletLocator.BIN_ENV, exe.toString())),
                new GauntletRunner(tmp.resolve("runs"), Duration.ofSeconds(2)), Duration.ofSeconds(60));
        VetlnkTools tools = new VetlnkTools(url -> {
            ScanResult result = new ScanResult(url);
            xyz.arrowstorm.vetlnk.core.check.RiskSynthesizer.synthesize(result);
            return result;
        }, PluginRegistry.empty(), Duration.ofSeconds(5), () -> List.of(gauntlet.scannerEntry()));
        server = VetlnkMcpServer.build(
                new StdioServerTransportProvider(VetlnkMcpServer.jsonMapper(), serverIn, serverOut), tools, gauntlet);

        Thread.ofVirtual().start(() -> {
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(clientIn, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    fromServer.add(JSON.readTree(line));
                }
            } catch (Exception ignored) {
                // pipe closed at the end of the test
            }
        });
        send("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\","
                + "\"capabilities\":{},\"clientInfo\":{\"name\":\"protocol-test\",\"version\":\"0\"}}}");
        next(10);
        send("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}");
    }

    @AfterEach
    void stop() {
        if (server != null) {
            server.close();
        }
    }

    private void send(String json) throws Exception {
        toServer.write((json + "\n").getBytes(StandardCharsets.UTF_8));
        toServer.flush();
    }

    private JsonNode next(int seconds) throws InterruptedException {
        JsonNode message = fromServer.poll(seconds, TimeUnit.SECONDS);
        assertNotNull(message, "no message from the server");
        return message;
    }

    @Test
    void toolsListHasAllFiveTools() throws Exception {
        start(FakeGauntletScripts.exiting(tmp, FakeGauntletScripts.WITH_FINDINGS, 0));
        send("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}");
        JsonNode tools = next(10).get("result").get("tools");
        List<String> names = new ArrayList<>();
        tools.forEach(t -> names.add(t.get("name").asText()));
        assertEquals(List.of("vet_link", "check_link_offline", "list_scanners", "gauntlet_scan", "gauntlet_runs"), names);
        JsonNode scan = tools.get(3);
        assertEquals("path", scan.get("inputSchema").get("required").get(0).asText());
        assertFalse(scan.get("annotations").get("destructiveHint").asBoolean());
        assertTrue(tools.get(4).get("annotations").get("readOnlyHint").asBoolean());
    }

    @Test
    void aSlowScanDoesNotBlockOtherRequests() throws Exception {
        Path target = Files.createDirectories(tmp.resolve("sample"));
        start(FakeGauntletScripts.sleeping(tmp, 4, FakeGauntletScripts.WITH_FINDINGS));

        send("{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"gauntlet_scan\","
                + "\"arguments\":{\"path\":\"" + target + "\"}}}");
        Thread.sleep(300);
        send("{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"ping\"}");
        send("{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"tools/call\",\"params\":{\"name\":\"check_link_offline\","
                + "\"arguments\":{\"url\":\"https://paypa1-secure.tk/\"}}}");

        List<Integer> order = new ArrayList<>();
        JsonNode scanResult = null;
        while (order.size() < 3) {
            JsonNode m = next(30);
            if (m.has("id")) {
                order.add(m.get("id").asInt());
                if (m.get("id").asInt() == 10) {
                    scanResult = m.get("result");
                }
            }
        }
        assertEquals(10, order.get(2), "the scan should answer last, got " + order);
        assertFalse(scanResult.get("isError").asBoolean());
        assertTrue(scanResult.get("content").get(0).get("text").asText().contains("COMPLETE (exit 1)"));
    }

    @Test
    void schemaRejectsUnknownStagesBeforeTheHandler() throws Exception {
        start(FakeGauntletScripts.exiting(tmp, FakeGauntletScripts.WITH_FINDINGS, 0));
        send("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"gauntlet_scan\","
                + "\"arguments\":{\"path\":\"" + tmp + "\",\"only\":[\"nope\"]}}}");
        JsonNode result = next(10).get("result");
        assertTrue(result.get("isError").asBoolean(), result.toString());
        assertFalse(Files.exists(tmp.resolve("runs")));
    }
}
