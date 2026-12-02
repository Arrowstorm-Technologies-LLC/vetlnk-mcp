package xyz.arrowstorm.vetlnk.gauntlet;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * A validated request for one {@code gauntlet scan}. Build it with {@link #of}; every value that
 * reaches the command line has been checked, and the command is always run as an argument list,
 * never through a shell.
 */
public record GauntletScanRequest(Path target, boolean deep, List<String> only, List<String> skip, String failOn,
                                  Duration timeout) {

    /** Gauntlet 0.2.0 stage names, in pipeline order. */
    public static final List<String> STAGES = List.of(
            "unpack", "semgrep", "sonar", "trivy", "gitleaks", "bincheck", "yara", "clamav", "capa", "policy");

    /** Severities accepted by {@code --fail-on}. */
    public static final List<String> FAIL_ON = List.of("critical", "high", "medium", "low");

    private static final int MAX_PATH_CHARS = 4096;

    public GauntletScanRequest {
        only = List.copyOf(only);
        skip = List.copyOf(skip);
    }

    /**
     * Validates raw tool arguments.
     *
     * @param rawPath absolute path to a directory or file; a leading {@code ~/} is expanded
     * @param failOn  {@code null} or one of {@link #FAIL_ON}
     * @param timeout must be positive and at most {@code maxTimeout}
     * @throws IllegalArgumentException with a message fit to show the caller
     */
    public static GauntletScanRequest of(String rawPath, boolean deep, List<String> only, List<String> skip,
                                         String failOn, Duration timeout, Duration maxTimeout) {
        Path target = validatePath(rawPath);
        List<String> onlyStages = validateStages("only", only);
        List<String> skipStages = validateStages("skip", skip);
        String fail = null;
        if (failOn != null && !failOn.isBlank()) {
            fail = failOn.strip().toLowerCase(Locale.ROOT);
            if (!FAIL_ON.contains(fail)) {
                throw new IllegalArgumentException("fail_on must be one of " + FAIL_ON + ", not '" + failOn + "'.");
            }
        }
        if (timeout == null || timeout.isNegative() || timeout.isZero()) {
            throw new IllegalArgumentException("timeout_seconds must be a positive number of seconds.");
        }
        if (timeout.compareTo(maxTimeout) > 0) {
            throw new IllegalArgumentException("timeout_seconds may be at most " + maxTimeout.toSeconds() + ".");
        }
        return new GauntletScanRequest(target, deep, onlyStages, skipStages, fail, timeout);
    }

    /** The arguments after the executable, for {@link ProcessBuilder}. */
    public List<String> arguments(Path outDir) {
        List<String> args = new ArrayList<>();
        args.add("scan");
        args.add(target.toString());
        args.add("--out");
        args.add(outDir.toString());
        if (deep) {
            args.add("--deep");
        }
        if (!only.isEmpty()) {
            args.add("--only");
            args.add(String.join(",", only));
        }
        if (!skip.isEmpty()) {
            args.add("--skip");
            args.add(String.join(",", skip));
        }
        if (failOn != null) {
            args.add("--fail-on");
            args.add(failOn);
        }
        return args;
    }

    static Path validatePath(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Argument 'path' must be a non-empty string.");
        }
        String value = raw.strip();
        if (value.length() > MAX_PATH_CHARS) {
            throw new IllegalArgumentException("Argument 'path' is too long.");
        }
        for (int i = 0; i < value.length(); i++) {
            if (Character.isISOControl(value.charAt(i))) {
                throw new IllegalArgumentException("Argument 'path' must not contain control characters.");
            }
        }
        if (value.equals("~")) {
            value = System.getProperty("user.home");
        } else if (value.startsWith("~/")) {
            value = System.getProperty("user.home") + value.substring(1);
        }
        Path path;
        try {
            path = Path.of(value);
        } catch (InvalidPathException e) {
            throw new IllegalArgumentException("Argument 'path' is not a valid path: " + e.getReason() + ".");
        }
        if (!path.isAbsolute()) {
            throw new IllegalArgumentException("Argument 'path' must be absolute (or start with ~/), got '" + raw + "'.");
        }
        Path real;
        try {
            real = path.normalize().toRealPath();
        } catch (IOException e) {
            throw new IllegalArgumentException("No such file or directory: " + path.normalize() + ".");
        }
        if (real.getParent() == null) {
            throw new IllegalArgumentException("Refusing to scan the filesystem root.");
        }
        if (!Files.isDirectory(real) && !Files.isRegularFile(real)) {
            throw new IllegalArgumentException("Path must be a directory or a regular file: " + real + ".");
        }
        if (!Files.isReadable(real)) {
            throw new IllegalArgumentException("Path is not readable: " + real + ".");
        }
        return real;
    }

    static List<String> validateStages(String argument, List<String> stages) {
        if (stages == null) {
            return List.of();
        }
        Set<String> out = new LinkedHashSet<>();
        for (String stage : stages) {
            String s = stage == null ? "" : stage.strip().toLowerCase(Locale.ROOT);
            if (!STAGES.contains(s)) {
                throw new IllegalArgumentException("Unknown stage '" + stage + "' in '" + argument
                        + "'; stages are " + String.join(", ", STAGES) + ".");
            }
            out.add(s);
        }
        return List.copyOf(out);
    }
}
