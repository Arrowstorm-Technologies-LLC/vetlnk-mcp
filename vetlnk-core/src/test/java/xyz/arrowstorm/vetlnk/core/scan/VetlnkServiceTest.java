package xyz.arrowstorm.vetlnk.core.scan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import xyz.arrowstorm.vetlnk.core.model.DnsblResult;
import xyz.arrowstorm.vetlnk.core.model.Hop;
import xyz.arrowstorm.vetlnk.core.model.RiskLevel;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;
import xyz.arrowstorm.vetlnk.core.spi.PluginRegistry;

class VetlnkServiceTest {

    @Test
    void offlineCheckRatesFromHeuristicsOnly() {
        ScanResult result = VetlnkService.vetOffline("paypa1-secure.tk/login?token=x");
        assertEquals("https://paypa1-secure.tk/login?token=x", result.getFinalUrl());
        assertTrue(result.getHops().isEmpty());
        assertEquals(RiskLevel.LOW, result.getRiskLevel());
        assertEquals(3, result.getRiskReasons().size());
    }

    @Test
    void offlineCheckOnABenignUrlIsUnknownNotClean() {
        assertEquals(RiskLevel.UNKNOWN, VetlnkService.vetOffline("https://example.com/about").getRiskLevel());
    }

    @Test
    void fullPipelineRunsPluginsBeforeRisk() {
        Scanner scanner = new Scanner(url -> List.of(Hop.of(url, 200)), domain -> null,
                domain -> List.of(DnsblResult.notListed("z")), url -> null);
        VetlnkService service = new VetlnkService(scanner, null, PluginRegistry.loadDefault());

        ScanResult result = service.vet("https://blocked.example/");

        assertEquals(RiskLevel.LOW, result.getRiskLevel());
        assertTrue(result.getHeuristics().stream().anyMatch(f -> f.name().equals("test_blocklist")));
    }
}
