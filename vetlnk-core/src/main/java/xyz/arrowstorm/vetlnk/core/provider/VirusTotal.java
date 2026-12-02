package xyz.arrowstorm.vetlnk.core.provider;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Iterator;
import xyz.arrowstorm.vetlnk.core.model.ProviderVerdict;
import xyz.arrowstorm.vetlnk.core.util.HttpSupport;

/** VirusTotal v3 URL lookup over REST (the same endpoint the Python tool falls back to). */
public final class VirusTotal {

    public static final String NAME = "VirusTotal";
    public static final String DEFAULT_API_BASE = "https://www.virustotal.com/api/v3";
    private static final int MAX_BODY = 4 * 1024 * 1024;

    private final HttpClient client;
    private final String apiBase;
    private final Duration timeout;
    private final ObjectMapper mapper = new ObjectMapper();

    public VirusTotal(HttpClient client, String apiBase, Duration timeout) {
        this.client = client;
        this.apiBase = apiBase;
        this.timeout = timeout;
    }

    /** VirusTotal's URL identifier: unpadded URL-safe base64 of the URL. */
    public static String urlId(String url) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(url.getBytes(StandardCharsets.UTF_8));
    }

    public ProviderVerdict queryUrl(String url, String apiKey) {
        String id = urlId(url);
        try {
            HttpRequest request = HttpRequest.newBuilder(HttpSupport.toUri(apiBase + "/urls/" + id))
                    .timeout(timeout)
                    .header("x-apikey", apiKey)
                    .header("User-Agent", HttpSupport.USER_AGENT)
                    .GET()
                    .build();
            HttpSupport.CappedResponse response = HttpSupport.sendCapped(client, request, MAX_BODY, timeout);
            if (response.statusCode() == 404) {
                return ProviderVerdict.note(NAME, "URL not previously scanned by VirusTotal.");
            }
            if (response.statusCode() >= 400) {
                return ProviderVerdict.error(NAME, "HTTP " + response.statusCode() + " from VirusTotal");
            }
            JsonNode stats = mapper.readTree(response.body()).path("data").path("attributes").path("last_analysis_stats");
            if (!stats.isObject()) {
                return ProviderVerdict.error(NAME, "unexpected response: no last_analysis_stats");
            }
            int total = 0;
            for (Iterator<JsonNode> it = stats.elements(); it.hasNext();) {
                total += it.next().asInt();
            }
            return new ProviderVerdict(NAME, true, stats.path("malicious").asInt(0), stats.path("suspicious").asInt(0),
                    stats.path("harmless").asInt(0), total, "https://www.virustotal.com/gui/url/" + id, null, null, null);
        } catch (IOException | IllegalArgumentException e) {
            return ProviderVerdict.error(NAME, e.getMessage());
        }
    }
}
