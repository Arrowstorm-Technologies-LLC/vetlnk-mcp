package xyz.arrowstorm.vetlnk.core.spi;

import java.util.List;
import xyz.arrowstorm.vetlnk.core.model.HeuristicFinding;

/**
 * Extension point for extra scanners.
 *
 * <p>Implementations are discovered with {@link java.util.ServiceLoader}: put the class on the
 * class path and list its fully qualified name in
 * {@code META-INF/services/xyz.arrowstorm.vetlnk.core.spi.ScannerPlugin}. Each plugin runs after
 * the built-in read-only checks and before risk synthesis; the findings it returns are appended to
 * the scan's heuristics and weighted by severity exactly like built-in ones.
 *
 * <p>No plugins ship with this project. With none on the class path, results are identical to a
 * scan without the plugin mechanism.
 *
 * <p>Contract:
 * <ul>
 *   <li>{@link #id()} is a short, stable, unique identifier such as {@code "example-blocklist"}.</li>
 *   <li>{@link #inspect(PluginInput)} must not throw for ordinary "nothing found" outcomes; return
 *       an empty list. Exceptions are caught and recorded as a scan note.</li>
 *   <li>Severity must be one of {@code info}, {@code low}, {@code medium}, {@code high}; findings
 *       with any other severity are rejected and noted.</li>
 *   <li>Plugins run in the caller's process with its permissions. Only install plugins you trust.</li>
 * </ul>
 */
public interface ScannerPlugin {

    /** Short, stable, unique identifier. */
    String id();

    /** One-line human description, shown by the MCP server's {@code list_scanners} tool. */
    default String description() {
        return "";
    }

    /** Inspects the gathered scan data and returns zero or more findings. */
    List<HeuristicFinding> inspect(PluginInput input) throws Exception;
}
