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
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;
import xyz.arrowstorm.vetlnk.core.spi.PluginRegistry;

/**
 * Drives the real SDK stdio transport with raw JSON-RPC lines, the way an MCP client does, to
 * check the wiring: handshake, tool listing, schema validation and tool calls.
 */
class McpProtocolTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private OutputStream toServer;
    private final BlockingQueue<JsonNode> fromServer = new LinkedBlockingQueue<>();
    private McpSyncServer server;
    private final List<String> scanned = new ArrayList<>();

    @BeforeEach
    void start() throws Exception {
        PipedInputStream serverIn = new PipedInputStream(1 << 16);
        toServer = new PipedOutputStream(serverIn);
        PipedInputStream clientIn = new PipedInputStream(1 << 16);
        PipedOutputStream serverOut = new PipedOutputStream(clientIn);

        VetlnkTools tools = new VetlnkTools(url -> {
            scanned.add(url);
            ScanResult result = new ScanResult(url);
            xyz.arrowstorm.vetlnk.core.check.RiskSynthesizer.synthesize(result);
            return result;
        }, PluginRegistry.empty(), Duration.ofSeconds(5));
        server = VetlnkMcpServer.build(
                new StdioServerTransportProvider(VetlnkMcpServer.jsonMapper(), serverIn, serverOut), tools);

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
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private void send(String json) throws Exception {
        toServer.write((json + "\n").getBytes(StandardCharsets.UTF_8));
        toServer.flush();
    }

    private JsonNode response(int id) throws InterruptedException {
        while (true) {
            JsonNode message = fromServer.poll(10, TimeUnit.SECONDS);
            assertNotNull(message, "no response for id " + id);
            if (message.has("id") && message.get("id").asInt() == id) {
                return message;
            }
        }
    }

    private JsonNode initialize() throws Exception {
        send("""
                {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25",
                 "capabilities":{},"clientInfo":{"name":"protocol-test","version":"0"}}}""".replace("\n", ""));
        JsonNode init = response(1);
        send("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}");
        return init;
    }

    @Test
    void handshakeAdvertisesToolsAndServerInfo() throws Exception {
        JsonNode init = initialize().get("result");
        assertEquals("2025-11-25", init.get("protocolVersion").asText());
        assertEquals("vetlnk-mcp", init.get("serverInfo").get("name").asText());
        assertTrue(init.get("capabilities").has("tools"));
        assertTrue(init.get("instructions").asText().contains("vet_link"));
    }

    @Test
    void toolsListHasTheThreeToolsWithSchemas() throws Exception {
        initialize();
        send("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}");
        JsonNode tools = response(2).get("result").get("tools");
        List<String> names = new ArrayList<>();
        tools.forEach(t -> names.add(t.get("name").asText()));
        assertEquals(List.of("vet_link", "check_link_offline", "list_scanners"), names);
        assertEquals("url", tools.get(0).get("inputSchema").get("required").get(0).asText());
        assertTrue(tools.get(0).get("annotations").get("readOnlyHint").asBoolean());
        assertFalse(tools.get(1).get("annotations").get("openWorldHint").asBoolean());
    }

    @Test
    void offlineToolCallReturnsAReport() throws Exception {
        initialize();
        send("""
                {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"check_link_offline",
                 "arguments":{"url":"https://paypa1-secure.tk/"}}}""".replace("\n", ""));
        JsonNode result = response(3).get("result");
        assertFalse(result.get("isError").asBoolean());
        assertTrue(result.get("content").get(0).get("text").asText().startsWith("Risk: Low Risk"));
        JsonNode report = JSON.readTree(result.get("content").get(1).get("text").asText());
        assertEquals("https://paypa1-secure.tk/", report.get("final_url").asText());
    }

    @Test
    void missingRequiredArgumentIsRejectedBeforeTheHandler() throws Exception {
        initialize();
        send("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"vet_link\",\"arguments\":{}}}");
        JsonNode result = response(4).get("result");
        assertTrue(result.get("isError").asBoolean(), result.toString());
        assertTrue(result.get("content").get(0).get("text").asText().contains("required property 'url'"));
        assertTrue(scanned.isEmpty());
    }

    @Test
    void vetLinkCallReachesTheScanner() throws Exception {
        initialize();
        send("""
                {"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"vet_link",
                 "arguments":{"url":"https://x.example/"}}}""".replace("\n", ""));
        JsonNode result = response(5).get("result");
        assertFalse(result.get("isError").asBoolean());
        assertEquals(List.of("https://x.example/"), scanned);
    }
}
