package xyz.arrowstorm.vetlnk.mcp;

import io.modelcontextprotocol.server.McpServerFeatures.SyncToolSpecification;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import io.modelcontextprotocol.spec.McpSchema.Tool;
import io.modelcontextprotocol.spec.McpSchema.ToolAnnotations;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Function;
import java.util.function.Supplier;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;
import xyz.arrowstorm.vetlnk.core.report.Reports;
import xyz.arrowstorm.vetlnk.core.scan.VetlnkService;
import xyz.arrowstorm.vetlnk.core.spi.PluginRegistry;
import xyz.arrowstorm.vetlnk.core.spi.ScannerPlugin;

/** The MCP tools exposed by the server, and their handlers. */
public final class VetlnkTools {

    public static final String VET_LINK = "vet_link";
    public static final String CHECK_LINK_OFFLINE = "check_link_offline";
    public static final String LIST_SCANNERS = "list_scanners";

    /** Built-in checks, in pipeline order, for {@code list_scanners}. */
    static final List<Map<String, String>> BUILT_IN_CHECKS = List.of(
            check("redirect_chain", "Follows redirects by hand, recording status, headers, timing, TLS certificate and IP/ASN per hop. Bodies are never read."),
            check("domain_age", "Registration age of the final host via RDAP; domains under 30 days old raise risk."),
            check("dnsbl", "Spamhaus DBL and SURBL domain blocklists over plain DNS."),
            check("heuristics", "Punycode, brand look-alikes, suspicious TLDs, IP-literal hosts, long redirect chains, high-entropy paths, sensitive query parameters, userinfo tricks."),
            check("file_type", "If the final URL serves a file: true type from at most 256 magic bytes, flagging declared-name mismatches."),
            check("providers", "VirusTotal and urlscan.io lookups, only when VT_API_KEY / URLSCAN_API_KEY are set."));

    private static final Map<String, Object> URL_SCHEMA = Map.of(
            "type", "object",
            "properties", Map.of("url", Map.of(
                    "type", "string",
                    "description", "The link to vet. A bare host such as example.com is treated as https://example.com.")),
            "required", List.of("url"),
            "additionalProperties", false);

    private static final Map<String, Object> EMPTY_SCHEMA = Map.of(
            "type", "object", "properties", Map.of(), "additionalProperties", false);

    private final Function<String, ScanResult> scanner;
    private final PluginRegistry plugins;
    private final Duration scanTimeout;
    private final Supplier<List<Map<String, Object>>> externalScanners;
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();

    public VetlnkTools(Function<String, ScanResult> scanner, PluginRegistry plugins, Duration scanTimeout) {
        this(scanner, plugins, scanTimeout, List::of);
    }

    /**
     * @param externalScanners entries listed under {@code external} by {@code list_scanners}
     *                         (external programs driven by other tools of this server)
     */
    public VetlnkTools(Function<String, ScanResult> scanner, PluginRegistry plugins, Duration scanTimeout,
                       Supplier<List<Map<String, Object>>> externalScanners) {
        this.scanner = scanner;
        this.plugins = plugins;
        this.scanTimeout = scanTimeout;
        this.externalScanners = externalScanners;
    }

    public static VetlnkTools createDefault(Duration scanTimeout, Supplier<List<Map<String, Object>>> externalScanners) {
        VetlnkService service = VetlnkService.createDefault();
        return new VetlnkTools(service::vet, service.plugins(), scanTimeout, externalScanners);
    }

    public List<SyncToolSpecification> specifications() {
        return List.of(
                SyncToolSpecification.builder()
                        .tool(Tool.builder(VET_LINK, URL_SCHEMA)
                                .title("Vet a link")
                                .description("Read-only safety check of a link before anyone opens it: follows its "
                                        + "redirects without downloading bodies, checks domain age, DNS blocklists, "
                                        + "TLS certificates and phishing heuristics, and identifies a served file's true "
                                        + "type from at most 256 bytes. Makes network requests to the link itself. "
                                        + "Returns a risk level (Clean, Low Risk, Suspicious, High Risk, Unknown) with "
                                        + "reasons, plus the full report as JSON.")
                                .annotations(annotations("Vet a link", true))
                                .build())
                        .callHandler((exchange, request) -> vetLink(request))
                        .build(),
                SyncToolSpecification.builder()
                        .tool(Tool.builder(CHECK_LINK_OFFLINE, URL_SCHEMA)
                                .title("Check a link offline")
                                .description("Checks only the text of a link (look-alike brands, punycode, suspicious "
                                        + "TLDs, IP hosts, sensitive query parameters, userinfo tricks). Makes no "
                                        + "network requests at all, so it cannot see redirects, domain age, blocklists "
                                        + "or files; a link with no textual red flags is rated Unknown, not Clean.")
                                .annotations(annotations("Check a link offline", false))
                                .build())
                        .callHandler((exchange, request) -> checkOffline(request))
                        .build(),
                SyncToolSpecification.builder()
                        .tool(Tool.builder(LIST_SCANNERS, EMPTY_SCHEMA)
                                .title("List scanners")
                                .description("Lists the built-in link checks, any scanner plug-ins loaded through "
                                        + "the ServiceLoader extension point, and external scanners driven by this "
                                        + "server (Gauntlet), with whether each external one is installed.")
                                .annotations(annotations("List scanners", false))
                                .build())
                        .callHandler((exchange, request) -> listScanners())
                        .build());
    }

    CallToolResult vetLink(CallToolRequest request) {
        String url = urlArgument(request);
        if (url == null) {
            return error("Argument 'url' must be a non-empty string.");
        }
        Future<ScanResult> future = executor.submit(() -> scanner.apply(url));
        try {
            return success(future.get(scanTimeout.toMillis(), TimeUnit.MILLISECONDS));
        } catch (TimeoutException e) {
            future.cancel(true);
            return error("Scan of " + url + " did not finish within " + scanTimeout.toSeconds() + " seconds.");
        } catch (InterruptedException e) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            return error("Scan was interrupted.");
        } catch (ExecutionException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            return error("Scan failed: " + cause);
        }
    }

    CallToolResult checkOffline(CallToolRequest request) {
        String url = urlArgument(request);
        if (url == null) {
            return error("Argument 'url' must be a non-empty string.");
        }
        return success(VetlnkService.vetOffline(url));
    }

    CallToolResult listScanners() {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("built_in", BUILT_IN_CHECKS);
        List<Map<String, String>> loaded = new ArrayList<>();
        for (ScannerPlugin plugin : plugins.plugins()) {
            loaded.add(check(plugin.id(), plugin.description()));
        }
        payload.put("plugins", loaded);
        payload.put("external", externalScanners.get());
        try {
            String json = Reports.mapper().writerWithDefaultPrettyPrinter().writeValueAsString(payload);
            return CallToolResult.builder().content(List.of(TextContent.builder(json).build())).isError(false).build();
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            return error("Could not serialize scanner list: " + e.getOriginalMessage());
        }
    }

    /** Short summary for the model to read first, then the full report in the Python tool's JSON shape. */
    static String summary(ScanResult result) {
        StringBuilder sb = new StringBuilder();
        sb.append("Risk: ").append(result.getRiskLevel().value()).append(" — ").append(result.getInputUrl()).append('\n');
        if (result.getFinalUrl() != null && !result.getFinalUrl().equals(result.getInputUrl())) {
            sb.append("Final URL: ").append(result.getFinalUrl()).append('\n');
        }
        if (!result.getRiskReasons().isEmpty()) {
            sb.append("Why:\n");
            result.getRiskReasons().forEach(r -> sb.append("- ").append(r).append('\n'));
        }
        if (!result.getScanErrors().isEmpty()) {
            sb.append("Notes:\n");
            result.getScanErrors().forEach(n -> sb.append("- ").append(n).append('\n'));
        }
        return sb.toString().stripTrailing();
    }

    private static CallToolResult success(ScanResult result) {
        String json = xyz.arrowstorm.vetlnk.core.util.PyJson.dumps(Reports.toTree(result));
        return CallToolResult.builder()
                .content(List.of(TextContent.builder(summary(result)).build(), TextContent.builder(json).build()))
                .isError(false)
                .build();
    }

    private static CallToolResult error(String message) {
        return CallToolResult.builder().content(List.of(TextContent.builder(message).build())).isError(true).build();
    }

    private static String urlArgument(CallToolRequest request) {
        Map<String, Object> args = request.arguments();
        Object value = args == null ? null : args.get("url");
        if (!(value instanceof String s) || s.isBlank()) {
            return null;
        }
        return s.strip();
    }

    private static ToolAnnotations annotations(String title, boolean openWorld) {
        return new ToolAnnotations(title, true, false, true, openWorld, null);
    }

    private static Map<String, String> check(String id, String description) {
        Map<String, String> entry = new LinkedHashMap<>();
        entry.put("id", id);
        entry.put("description", description);
        return entry;
    }
}
