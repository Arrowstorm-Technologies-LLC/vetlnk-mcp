package xyz.arrowstorm.vetlnk.core.spi;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.Set;
import xyz.arrowstorm.vetlnk.core.model.HeuristicFinding;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;

/** Holds the loaded {@link ScannerPlugin}s and applies them to scan results. */
public final class PluginRegistry {

    private static final Set<String> SEVERITIES = Set.of("info", "low", "medium", "high");

    private final List<ScannerPlugin> plugins;

    public PluginRegistry(List<ScannerPlugin> plugins) {
        Map<String, ScannerPlugin> byId = new LinkedHashMap<>();
        for (ScannerPlugin plugin : plugins) {
            byId.putIfAbsent(plugin.id(), plugin);
        }
        this.plugins = List.copyOf(byId.values());
    }

    public static PluginRegistry empty() {
        return new PluginRegistry(List.of());
    }

    /** Discovers plugins on the given class loader with {@link ServiceLoader}. */
    public static PluginRegistry load(ClassLoader loader) {
        List<ScannerPlugin> found = new ArrayList<>();
        ServiceLoader.load(ScannerPlugin.class, loader).forEach(found::add);
        return new PluginRegistry(found);
    }

    public static PluginRegistry loadDefault() {
        return load(PluginRegistry.class.getClassLoader());
    }

    public List<ScannerPlugin> plugins() {
        return plugins;
    }

    /** Runs every plugin, appending valid findings to the heuristics and failures to scan notes. */
    public void apply(ScanResult result) {
        for (ScannerPlugin plugin : plugins) {
            List<HeuristicFinding> findings;
            try {
                findings = plugin.inspect(PluginInput.of(result));
            } catch (Exception | LinkageError e) {
                result.getScanErrors().add("plugin " + plugin.id() + " failed: " + e);
                continue;
            }
            if (findings == null) {
                continue;
            }
            for (HeuristicFinding finding : findings) {
                if (finding == null || finding.name() == null || !SEVERITIES.contains(finding.severity())) {
                    result.getScanErrors().add("plugin " + plugin.id() + " returned an invalid finding; ignored");
                    continue;
                }
                result.getHeuristics().add(finding);
            }
        }
    }
}
