package xyz.arrowstorm.vetlnk.core.scan;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.List;
import xyz.arrowstorm.vetlnk.core.check.DnsClient;
import xyz.arrowstorm.vetlnk.core.check.Dnsbl;
import xyz.arrowstorm.vetlnk.core.check.FileTypeProbe;
import xyz.arrowstorm.vetlnk.core.check.Heuristics;
import xyz.arrowstorm.vetlnk.core.check.RdapDomainAge;
import xyz.arrowstorm.vetlnk.core.check.RedirectTracker;
import xyz.arrowstorm.vetlnk.core.check.RiskSynthesizer;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;
import xyz.arrowstorm.vetlnk.core.provider.EnhancedChecks;
import xyz.arrowstorm.vetlnk.core.spi.PluginRegistry;
import xyz.arrowstorm.vetlnk.core.util.HttpSupport;

/**
 * Entry point used by the CLI and the MCP server: scan, optional provider checks, plugins, then
 * risk synthesis, in the same order as the Python CLI (minus detonation, which is not ported).
 */
public final class VetlnkService {

    private final Scanner scanner;
    private final EnhancedChecks enhanced;
    private final PluginRegistry plugins;

    public VetlnkService(Scanner scanner, EnhancedChecks enhanced, PluginRegistry plugins) {
        this.scanner = scanner;
        this.enhanced = enhanced;
        this.plugins = plugins == null ? PluginRegistry.empty() : plugins;
    }

    /** Production wiring: real HTTP, system DNS, RDAP, env-var provider keys, ServiceLoader plugins. */
    public static VetlnkService createDefault() {
        Duration timeout = HttpSupport.DEFAULT_TIMEOUT;
        DnsClient dns = DnsClient.system(4000);
        HttpClient noRedirects = HttpSupport.newClient(false, timeout);
        HttpClient followRedirects = HttpSupport.newClient(true, timeout);
        RedirectTracker tracker = RedirectTracker.withDefaults(noRedirects, timeout, dns);
        RdapDomainAge rdap = new RdapDomainAge();
        Dnsbl dnsbl = new Dnsbl(dns);
        FileTypeProbe probe = new FileTypeProbe(followRedirects, timeout);
        Scanner scanner = new Scanner(tracker::follow, rdap::lookup, dnsbl::checkDomain, probe::probe);
        return new VetlnkService(scanner, EnhancedChecks.fromEnvironment(), PluginRegistry.loadDefault());
    }

    public PluginRegistry plugins() {
        return plugins;
    }

    /** Full read-only scan of one URL. Makes network requests to the URL and to lookup services. */
    public ScanResult vet(String url) {
        ScanResult result = scanner.scan(url);
        if (enhanced != null) {
            enhanced.run(result);
        }
        plugins.apply(result);
        RiskSynthesizer.synthesize(result);
        return result;
    }

    /**
     * Offline pass: only the URL-string heuristics and risk synthesis, with no network access of
     * any kind (no HTTP, no DNS) and no plugins. Without hops or lookups, the rating stays
     * "Unknown" unless a heuristic fires.
     */
    public static ScanResult vetOffline(String url) {
        ScanResult result = new ScanResult(url);
        Scanner.Normalized normalized = Scanner.normalize(url);
        if (normalized.note() != null) {
            result.getScanErrors().add(normalized.note());
        }
        result.setFinalUrl(normalized.url());
        try {
            result.setHeuristics(Heuristics.run(normalized.url(), List.of()));
        } catch (RuntimeException e) {
            result.getScanErrors().add("heuristics failed: " + e.getMessage());
        }
        RiskSynthesizer.synthesize(result);
        return result;
    }
}
