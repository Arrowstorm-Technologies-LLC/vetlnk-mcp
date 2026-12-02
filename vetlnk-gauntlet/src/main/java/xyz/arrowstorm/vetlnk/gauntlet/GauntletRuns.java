package xyz.arrowstorm.vetlnk.gauntlet;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/** Lists past Gauntlet runs by reading the {@code findings.json} files under the runs directory. */
public final class GauntletRuns {

    /** Environment variable that overrides the runs directory. */
    public static final String RUNS_ENV = "VETLNK_GAUNTLET_RUNS_DIR";

    private static final int MAX_DEPTH = 4;

    private GauntletRuns() {
    }

    /** One past run. {@code report} is {@code null} and {@code error} set when its findings.json could not be read. */
    public record Run(Path runDir, FileTime modified, GauntletReport report, String error) {
    }

    /**
     * The directory Gauntlet writes runs to: {@value #RUNS_ENV} if set, else
     * {@code $XDG_DATA_HOME/gauntlet/runs}, else {@code ~/.local/share/gauntlet/runs} (Gauntlet's
     * own default).
     */
    public static Path defaultRunsDir(Map<String, String> env) {
        String explicit = env.get(RUNS_ENV);
        if (explicit != null && !explicit.isBlank()) {
            return Path.of(explicit.strip());
        }
        String xdg = env.get("XDG_DATA_HOME");
        Path data = xdg != null && !xdg.isBlank() && Path.of(xdg).isAbsolute()
                ? Path.of(xdg)
                : Path.of(System.getProperty("user.home"), ".local", "share");
        return data.resolve("gauntlet").resolve("runs");
    }

    /**
     * Newest first. {@code name} (optional) keeps runs whose project name, or first directory
     * under the runs directory, equals it. Symlinks such as Gauntlet's {@code latest} are not
     * followed, so no run is listed twice.
     */
    public static List<Run> list(Path runsDir, String name, int limit) throws IOException {
        if (!Files.isDirectory(runsDir)) {
            return List.of();
        }
        List<Path> files;
        try (Stream<Path> walk = Files.walk(runsDir, MAX_DEPTH)) {
            files = walk.filter(p -> p.getFileName().toString().equals("findings.json") && Files.isRegularFile(p))
                    .toList();
        } catch (UncheckedIOException e) {
            throw e.getCause();
        }
        List<Run> runs = new ArrayList<>();
        for (Path f : files) {
            FileTime modified;
            try {
                modified = Files.getLastModifiedTime(f);
            } catch (IOException e) {
                continue;
            }
            GauntletReport report = null;
            String error = null;
            try {
                report = GauntletReport.read(f);
            } catch (IOException | IllegalArgumentException e) {
                error = "unreadable findings.json: " + e.getMessage();
            }
            if (name != null && !name.isBlank()) {
                String first = runsDir.relativize(f).getName(0).toString();
                boolean match = name.equals(first) || (report != null && name.equals(report.name()));
                if (!match) {
                    continue;
                }
            }
            runs.add(new Run(f.getParent(), modified, report, error));
        }
        runs.sort(Comparator.comparing(Run::modified).reversed());
        return runs.size() > limit ? List.copyOf(runs.subList(0, limit)) : List.copyOf(runs);
    }
}
