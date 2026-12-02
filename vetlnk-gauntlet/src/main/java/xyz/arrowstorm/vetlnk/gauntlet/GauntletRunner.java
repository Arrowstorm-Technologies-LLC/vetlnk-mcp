package xyz.arrowstorm.vetlnk.gauntlet;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * Runs {@code gauntlet scan} as a child process.
 *
 * <ul>
 *   <li>The command is an argument list for {@link ProcessBuilder}; no shell is involved.</li>
 *   <li>Each scan gets a fresh {@code --out} directory under {@code <runs>/vetlnk-mcp/}, so the
 *       runs show up in {@code gauntlet runs} and in {@link GauntletRuns}.</li>
 *   <li>The child's stdin is closed at once and its output goes to a log file in the run
 *       directory, so it can never read from or write to an MCP stdio stream.</li>
 *   <li>On timeout, or when {@link #stopAll()} is called at shutdown, the child and all its
 *       descendants (the container engine clients) are sent SIGTERM, then killed after a grace
 *       period.</li>
 *   <li>One scan runs at a time; a second concurrent call fails fast with {@link BusyException}.</li>
 * </ul>
 */
public final class GauntletRunner {

    /** Name of the file in the run directory that receives Gauntlet's console output. */
    public static final String OUTPUT_LOG = "gauntlet-output.log";

    /** Subdirectory of the runs directory that holds this project's runs. */
    public static final String RUNS_SUBDIR = "vetlnk-mcp";

    private static final int TAIL_LINES = 40;
    private static final int TAIL_LINE_CHARS = 400;
    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");

    private final Path runsDir;
    private final Duration grace;
    private final Semaphore oneAtATime = new Semaphore(1);
    private final Set<Process> running = ConcurrentHashMap.newKeySet();

    /** Thrown when a scan is requested while another one is still running. */
    public static final class BusyException extends Exception {
        private static final long serialVersionUID = 1L;

        BusyException() {
            super("Another gauntlet scan is still running in this server; wait for it to finish.");
        }
    }

    /**
     * @param runsDir Gauntlet's runs directory; scans write to {@code runsDir/vetlnk-mcp/<label>-<time>-<random>}
     * @param grace   how long stopped processes get between SIGTERM and SIGKILL
     */
    public GauntletRunner(Path runsDir, Duration grace) {
        this.runsDir = runsDir;
        this.grace = grace;
    }

    public Path runsDir() {
        return runsDir;
    }

    /** Runs one scan with the given gauntlet executable and waits for it, up to the request's timeout. */
    public GauntletOutcome scan(Path executable, GauntletScanRequest request)
            throws BusyException, IOException, InterruptedException {
        if (!oneAtATime.tryAcquire()) {
            throw new BusyException();
        }
        try {
            return runScan(executable, request);
        } finally {
            oneAtATime.release();
        }
    }

    private GauntletOutcome runScan(Path executable, GauntletScanRequest request)
            throws IOException, InterruptedException {
        Path base = runsDir.resolve(RUNS_SUBDIR);
        Files.createDirectories(base);
        Path runDir = Files.createTempDirectory(base, label(request.target()) + "-" + LocalDateTime.now().format(STAMP) + "-");
        Path log = runDir.resolve(OUTPUT_LOG);

        List<String> command = new ArrayList<>();
        command.add(executable.toString());
        command.addAll(request.arguments(runDir));
        ProcessBuilder pb = new ProcessBuilder(command)
                .redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.appendTo(log.toFile()));

        long started = System.nanoTime();
        Process process = pb.start();
        running.add(process);
        try {
            process.getOutputStream().close();
            boolean exited;
            try {
                exited = process.waitFor(request.timeout().toMillis(), TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                stopTree(process, grace);
                throw e;
            }
            if (!exited) {
                stopTree(process, grace);
                return new GauntletOutcome(GauntletOutcome.Status.TIMED_OUT, null, runDir, null, tail(log),
                        Duration.ofNanos(System.nanoTime() - started));
            }
            int code = process.exitValue();
            GauntletReport report = null;
            List<String> tail = tail(log);
            Path findings = runDir.resolve("findings.json");
            if (Files.isRegularFile(findings)) {
                try {
                    report = GauntletReport.read(findings);
                } catch (IOException | IllegalArgumentException e) {
                    tail = new ArrayList<>(tail);
                    tail.add("vetlnk: could not read findings.json: " + e.getMessage());
                }
            }
            return new GauntletOutcome(GauntletOutcome.Status.EXITED, code, runDir, report, tail,
                    Duration.ofNanos(System.nanoTime() - started));
        } finally {
            running.remove(process);
        }
    }

    /** Stops every scan still running; for the server's shutdown hook. */
    public void stopAll() {
        for (Process p : List.copyOf(running)) {
            stopTree(p, grace);
        }
    }

    /**
     * SIGTERM to the descendants and the process (container engine clients forward it to their
     * containers, which are started with {@code --rm}), then SIGKILL to whatever is left after the
     * grace period.
     */
    static void stopTree(Process process, Duration grace) {
        List<ProcessHandle> descendants = process.descendants().toList();
        descendants.forEach(ProcessHandle::destroy);
        process.destroy();
        long deadline = System.nanoTime() + grace.toNanos();
        List<ProcessHandle> all = new ArrayList<>(descendants);
        all.add(process.toHandle());
        for (ProcessHandle h : all) {
            long left = deadline - System.nanoTime();
            if (left > 0) {
                try {
                    h.onExit().get(left, TimeUnit.NANOSECONDS);
                } catch (Exception ignored) {
                    // still alive, or interrupted: killed below
                }
            }
        }
        for (ProcessHandle h : all) {
            if (h.isAlive()) {
                h.destroyForcibly();
            }
        }
    }

    static String label(Path target) {
        Path name = target.getFileName();
        String s = name == null ? "target" : name.toString().replaceAll("[^A-Za-z0-9._-]", "_");
        if (s.isEmpty() || s.startsWith(".")) {
            s = "t" + s;
        }
        return s.length() > 40 ? s.substring(0, 40) : s;
    }

    static List<String> tail(Path log) {
        List<String> lines;
        try {
            lines = Files.readAllLines(log, StandardCharsets.UTF_8);
        } catch (IOException e) {
            try {
                lines = List.of(new String(Files.readAllBytes(log), StandardCharsets.ISO_8859_1).split("\n"));
            } catch (IOException e2) {
                return List.of();
            }
        }
        List<String> out = new ArrayList<>();
        for (String line : lines.subList(Math.max(0, lines.size() - TAIL_LINES), lines.size())) {
            out.add(line.length() > TAIL_LINE_CHARS ? line.substring(0, TAIL_LINE_CHARS) + "…" : line);
        }
        return out;
    }
}
