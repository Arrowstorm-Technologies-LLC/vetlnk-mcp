package xyz.arrowstorm.vetlnk.core.spi;

import java.util.List;
import xyz.arrowstorm.vetlnk.core.model.DnsblResult;
import xyz.arrowstorm.vetlnk.core.model.DomainInfo;
import xyz.arrowstorm.vetlnk.core.model.FileInfo;
import xyz.arrowstorm.vetlnk.core.model.HeuristicFinding;
import xyz.arrowstorm.vetlnk.core.model.Hop;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;

/** Read-only snapshot of a scan handed to each {@link ScannerPlugin}. */
public record PluginInput(
        String inputUrl,
        String finalUrl,
        List<Hop> hops,
        DomainInfo domainInfo,
        List<DnsblResult> dnsblResults,
        List<HeuristicFinding> heuristics,
        FileInfo fileInfo) {

    public PluginInput {
        hops = List.copyOf(hops);
        dnsblResults = List.copyOf(dnsblResults);
        heuristics = List.copyOf(heuristics);
    }

    public static PluginInput of(ScanResult result) {
        return new PluginInput(result.getInputUrl(), result.getFinalUrl(), result.getHops(), result.getDomainInfo(),
                result.getDnsblResults(), result.getHeuristics(), result.getFileInfo());
    }
}
