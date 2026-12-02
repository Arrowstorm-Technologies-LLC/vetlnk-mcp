package xyz.arrowstorm.vetlnk.core.provider;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import xyz.arrowstorm.vetlnk.core.model.ProviderVerdict;
import xyz.arrowstorm.vetlnk.core.util.HttpSupport;

/**
 * urlscan.io lookup. Searches existing scans only (no quota cost, nothing submitted), which is
 * the mode the Python tool's scan command uses.
 */
public final class UrlScan {

    public static final String NAME = "urlscan.io";
    public static final String DEFAULT_API_BASE = "https://urlscan.io/api/v1";
    private static final int MAX_BODY = 4 * 1024 * 1024;

    private final HttpClient client;
    private final String apiBase;
    private final Duration timeout;
    private final ObjectMapper mapper = new ObjectMapper();

    public UrlScan(HttpClient client, String apiBase, Duration timeout) {
        this.client = client;
        this.apiBase = apiBase;
        this.timeout = timeout;
    }

    public ProviderVerdict searchUrl(String url, String apiKey) {
        try {
            String q = URLEncoder.encode("page.url:\"" + url + "\"", StandardCharsets.UTF_8);
            HttpRequest request = HttpRequest.newBuilder(HttpSupport.toUri(apiBase + "/search/?q=" + q))
                    .timeout(timeout)
                    .header("API-Key", apiKey)
                    .header("User-Agent", HttpSupport.USER_AGENT)
                    .GET()
                    .build();
            HttpSupport.CappedResponse response = HttpSupport.sendCapped(client, request, MAX_BODY, timeout);
            if (response.statusCode() >= 400) {
                return ProviderVerdict.error(NAME, "HTTP " + response.statusCode() + " from urlscan.io");
            }
            JsonNode results = mapper.readTree(response.body()).path("results");
            if (results.isArray() && !results.isEmpty()) {
                JsonNode latest = results.get(0);
                boolean malicious = latest.path("verdicts").path("overall").path("malicious").asBoolean(false);
                return new ProviderVerdict(NAME, true, malicious ? 1 : 0, null, null, null,
                        latest.path("result").asText(null), latest.path("screenshot").asText(null),
                        "Result from a prior scan of this URL.", null);
            }
            return ProviderVerdict.note(NAME, "No prior scan found.");
        } catch (IOException | IllegalArgumentException e) {
            return ProviderVerdict.error(NAME, e.getMessage());
        }
    }
}
