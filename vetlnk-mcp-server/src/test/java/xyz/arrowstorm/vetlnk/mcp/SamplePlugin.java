package xyz.arrowstorm.vetlnk.mcp;

import java.util.List;
import xyz.arrowstorm.vetlnk.core.model.HeuristicFinding;
import xyz.arrowstorm.vetlnk.core.spi.PluginInput;
import xyz.arrowstorm.vetlnk.core.spi.ScannerPlugin;

/** Test-only plugin proving the server picks up ServiceLoader registrations. */
public class SamplePlugin implements ScannerPlugin {
    @Override
    public String id() {
        return "sample-plugin";
    }

    @Override
    public String description() {
        return "Test plugin; never shipped.";
    }

    @Override
    public List<HeuristicFinding> inspect(PluginInput input) {
        return List.of();
    }
}
