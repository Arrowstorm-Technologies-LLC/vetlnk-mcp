package xyz.arrowstorm.vetlnk.mcp;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.json.jackson2.JacksonMcpJsonMapper;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.transport.StdioServerTransportProvider;
import io.modelcontextprotocol.spec.McpSchema.ServerCapabilities;
import io.modelcontextprotocol.spec.McpServerTransportProvider;
import java.io.IOException;
import java.io.InputStream;
import java.time.Duration;
import java.util.Properties;

/**
 * MCP server over stdio. Speaks the 2025-11-25 protocol revision (and earlier) through the
 * official MCP Java SDK's server API.
 */
public final class VetlnkMcpServer {

    public static final String NAME = "vetlnk-mcp";
    static final String TIMEOUT_ENV = "VETLNK_MCP_SCAN_TIMEOUT_SECONDS";
    static final int DEFAULT_TIMEOUT_SECONDS = 120;

    private static final String INSTRUCTIONS = "Use vet_link to check a link before opening, fetching or "
            + "recommending it; it is read-only and never downloads more than 256 bytes of a file. Use "
            + "check_link_offline when no network access to the link is wanted. Report the risk level and "
            + "the reasons; 'Unknown' means not enough data, not 'safe'.";

    private VetlnkMcpServer() {
    }

    public static String version() {
        Properties props = new Properties();
        try (InputStream in = VetlnkMcpServer.class.getResourceAsStream("/vetlnk-mcp.properties")) {
            if (in != null) {
                props.load(in);
            }
        } catch (IOException ignored) {
            // fall through to "unknown"
        }
        return props.getProperty("version", "unknown");
    }

    public static McpJsonMapper jsonMapper() {
        return new JacksonMcpJsonMapper(new ObjectMapper());
    }

    /** Builds the server on any transport provider; used by main and by the protocol tests. */
    public static McpSyncServer build(McpServerTransportProvider transport, VetlnkTools tools) {
        return McpServer.sync(transport)
                .serverInfo(NAME, version())
                .instructions(INSTRUCTIONS)
                .jsonMapper(jsonMapper())
                .capabilities(ServerCapabilities.builder().tools(false).build())
                .tools(tools.specifications())
                .build();
    }

    static Duration scanTimeout(String configured) {
        if (configured == null || configured.isBlank()) {
            return Duration.ofSeconds(DEFAULT_TIMEOUT_SECONDS);
        }
        long seconds = Long.parseLong(configured.strip());
        if (seconds <= 0) {
            throw new IllegalArgumentException(TIMEOUT_ENV + " must be a positive number of seconds");
        }
        return Duration.ofSeconds(seconds);
    }

    public static void main(String[] args) {
        if (args.length > 0 && (args[0].equals("--version") || args[0].equals("-V"))) {
            System.out.println(NAME + " " + version());
            return;
        }
        VetlnkTools tools = VetlnkTools.createDefault(scanTimeout(System.getenv(TIMEOUT_ENV)));
        build(new StdioServerTransportProvider(jsonMapper()), tools);
        // The transport's reader and writer threads keep the process alive until the client
        // closes stdin or terminates the process.
    }
}
