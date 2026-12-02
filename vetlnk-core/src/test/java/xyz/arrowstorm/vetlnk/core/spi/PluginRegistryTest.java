package xyz.arrowstorm.vetlnk.core.spi;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import xyz.arrowstorm.vetlnk.core.check.RiskSynthesizer;
import xyz.arrowstorm.vetlnk.core.model.HeuristicFinding;
import xyz.arrowstorm.vetlnk.core.model.Hop;
import xyz.arrowstorm.vetlnk.core.model.RiskLevel;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;
import xyz.arrowstorm.vetlnk.core.report.Reports;

class PluginRegistryTest {

    private static ScanResult result() {
        ScanResult result = new ScanResult("https://blocked.example/");
        result.setFinalUrl("https://blocked.example/");
        result.setHops(List.of(Hop.of("https://blocked.example/", 200)));
        return result;
    }

    @Test
    void serviceLoaderDiscoversTheTestPlugin() {
        PluginRegistry registry = PluginRegistry.loadDefault();
        assertEquals(List.of("test-blocklist"), registry.plugins().stream().map(ScannerPlugin::id).toList());
    }

    @Test
    void pluginFindingsFeedRiskLikeBuiltInOnes() {
        ScanResult result = result();
        PluginRegistry.loadDefault().apply(result);
        RiskSynthesizer.synthesize(result);
        assertEquals(1, result.getHeuristics().size());
        assertEquals(RiskLevel.LOW, result.getRiskLevel());
        assertTrue(result.getRiskReasons().get(0).contains("test blocklist"));
    }

    @Test
    void failingPluginIsNotedAndOthersStillRun() {
        ScannerPlugin broken = new ScannerPlugin() {
            @Override
            public String id() {
                return "broken";
            }

            @Override
            public List<HeuristicFinding> inspect(PluginInput input) {
                throw new IllegalStateException("kaboom");
            }
        };
        ScanResult result = result();
        new PluginRegistry(List.of(broken, new TestBlocklistPlugin())).apply(result);
        assertTrue(result.getScanErrors().get(0).startsWith("plugin broken failed:"));
        assertEquals(1, result.getHeuristics().size());
    }

    @Test
    void invalidSeverityIsRejected() {
        ScannerPlugin sloppy = new ScannerPlugin() {
            @Override
            public String id() {
                return "sloppy";
            }

            @Override
            public List<HeuristicFinding> inspect(PluginInput input) {
                return List.of(new HeuristicFinding("x", true, "d", "critical"));
            }
        };
        ScanResult result = result();
        new PluginRegistry(List.of(sloppy)).apply(result);
        assertTrue(result.getHeuristics().isEmpty());
        assertEquals(List.of("plugin sloppy returned an invalid finding; ignored"), result.getScanErrors());
    }

    @Test
    void emptyRegistryLeavesResultsByteIdentical() {
        ScanResult withRegistry = result();
        PluginRegistry.empty().apply(withRegistry);
        assertEquals(Reports.json(List.of(result())), Reports.json(List.of(withRegistry)));
    }

    @Test
    void pluginInputIsReadOnly() {
        PluginInput input = PluginInput.of(result());
        org.junit.jupiter.api.Assertions.assertThrows(UnsupportedOperationException.class,
                () -> input.hops().add(Hop.of("x", 1)));
    }
}
