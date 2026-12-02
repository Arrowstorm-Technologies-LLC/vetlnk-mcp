package xyz.arrowstorm.vetlnk.core.provider;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.function.Function;
import xyz.arrowstorm.vetlnk.core.model.ProviderVerdict;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;
import xyz.arrowstorm.vetlnk.core.util.HttpSupport;

/**
 * Optional reputation checks that run only when an API key is present. Keys come from the
 * {@code VT_API_KEY} and {@code URLSCAN_API_KEY} environment variables; the Python tool's OS
 * keychain and {@code vetlnk config} flow are not ported. A missing key is never an error: the
 * report just notes that the check was skipped.
 */
public final class EnhancedChecks {

    public static final String VT_ENV = "VT_API_KEY";
    public static final String URLSCAN_ENV = "URLSCAN_API_KEY";

    private final Function<String, String> env;
    private final VirusTotal virusTotal;
    private final UrlScan urlScan;

    public EnhancedChecks(Function<String, String> env, VirusTotal virusTotal, UrlScan urlScan) {
        this.env = env;
        this.virusTotal = virusTotal;
        this.urlScan = urlScan;
    }

    public static EnhancedChecks fromEnvironment() {
        HttpClient client = HttpSupport.newClient(false, HttpSupport.DEFAULT_TIMEOUT);
        return new EnhancedChecks(System::getenv,
                new VirusTotal(client, VirusTotal.DEFAULT_API_BASE, HttpSupport.DEFAULT_TIMEOUT),
                new UrlScan(client, UrlScan.DEFAULT_API_BASE, HttpSupport.DEFAULT_TIMEOUT));
    }

    public void run(ScanResult result) {
        String url = result.getFinalUrl() != null ? result.getFinalUrl() : result.getInputUrl();

        String vtKey = key(VT_ENV);
        result.getProviderVerdicts().add(vtKey != null
                ? virusTotal.queryUrl(url, vtKey)
                : ProviderVerdict.unavailable(VirusTotal.NAME, "No VirusTotal API key configured (set " + VT_ENV + ")."));

        String urlscanKey = key(URLSCAN_ENV);
        result.getProviderVerdicts().add(urlscanKey != null
                ? urlScan.searchUrl(url, urlscanKey)
                : ProviderVerdict.unavailable(UrlScan.NAME, "No urlscan.io API key configured (set " + URLSCAN_ENV + ")."));
    }

    private String key(String name) {
        String value = env.apply(name);
        return value == null || value.isEmpty() ? null : value;
    }
}
