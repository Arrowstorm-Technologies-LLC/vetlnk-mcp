package xyz.arrowstorm.vetlnk.core.spi;

import java.util.List;
import xyz.arrowstorm.vetlnk.core.model.HeuristicFinding;

/** Test-only plugin, registered through META-INF/services in the test resources. */
public class TestBlocklistPlugin implements ScannerPlugin {

    @Override
    public String id() {
        return "test-blocklist";
    }

    @Override
    public String description() {
        return "Flags hosts on a fixed in-memory test list.";
    }

    @Override
    public List<HeuristicFinding> inspect(PluginInput input) {
        if (input.finalUrl() != null && input.finalUrl().contains("blocked.example")) {
            return List.of(HeuristicFinding.hit("test_blocklist", "Host is on the test blocklist.", "medium"));
        }
        return List.of();
    }
}
