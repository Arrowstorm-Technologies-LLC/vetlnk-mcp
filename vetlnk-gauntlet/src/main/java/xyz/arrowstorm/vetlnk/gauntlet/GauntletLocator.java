package xyz.arrowstorm.vetlnk.gauntlet;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;

/**
 * Finds the {@code gauntlet} executable: {@value #BIN_ENV} when set, otherwise the first
 * executable named {@code gauntlet} on {@code PATH}. Looked up on every call, so installing
 * Gauntlet while the server runs needs no restart.
 */
public final class GauntletLocator {

    /** Environment variable that names the gauntlet executable explicitly. */
    public static final String BIN_ENV = "VETLNK_GAUNTLET_BIN";

    private final Map<String, String> env;

    public GauntletLocator(Map<String, String> env) {
        this.env = Map.copyOf(env);
    }

    public static GauntletLocator system() {
        return new GauntletLocator(System.getenv());
    }

    /** The executable, if one was found. */
    public Optional<Path> find() {
        String explicit = env.get(BIN_ENV);
        if (explicit != null && !explicit.isBlank()) {
            return executable(explicit.strip());
        }
        String path = env.getOrDefault("PATH", "");
        for (String dir : path.split(File.pathSeparator)) {
            if (dir.isBlank()) {
                continue;
            }
            Optional<Path> found = executable(dir + File.separator + "gauntlet");
            if (found.isPresent()) {
                return found;
            }
        }
        return Optional.empty();
    }

    /** Plain-language explanation for when {@link #find()} is empty. */
    public String notFoundMessage() {
        String explicit = env.get(BIN_ENV);
        String where = explicit != null && !explicit.isBlank()
                ? BIN_ENV + " is set to '" + explicit.strip() + "', which is not an executable file"
                : "no executable named 'gauntlet' is on PATH (set " + BIN_ENV + " to its full path to point at it)";
        return "Gauntlet is not installed or not reachable: " + where + ". Install it from "
                + "https://github.com/Arrowstorm-Technologies-LLC/gauntlet (it needs podman or docker) and run "
                + "'gauntlet setup'. The link tools (vet_link, check_link_offline, list_scanners) are unaffected.";
    }

    private static Optional<Path> executable(String candidate) {
        try {
            Path p = Path.of(candidate);
            if (p.isAbsolute() && Files.isRegularFile(p) && Files.isExecutable(p)) {
                return Optional.of(p);
            }
        } catch (InvalidPathException ignored) {
            // not a usable path
        }
        return Optional.empty();
    }
}
