package xyz.arrowstorm.vetlnk.gauntlet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import xyz.arrowstorm.vetlnk.core.model.RiskLevel;

class GauntletRunnerTest {

    @TempDir
    Path tmp;

    private Path target() throws Exception {
        Path t = tmp.resolve("project");
        Files.createDirectories(t);
        Files.writeString(t.resolve("app.py"), "print('hi')\n");
        return t;
    }

    private GauntletScanRequest request(Path target, Duration timeout) {
        return GauntletScanRequest.of(target.toString(), false, List.of(), List.of(), null, timeout, Duration.ofHours(2));
    }

    private GauntletRunner runner() {
        return new GauntletRunner(tmp.resolve("runs"), Duration.ofSeconds(2));
    }

    @Test
    void completeScanWithFindingsIsParsedAndMapped() throws Exception {
        Path exe = FakeGauntlet.exiting(tmp, FakeGauntlet.COMPLETE_WITH_FINDINGS, 0);
        GauntletOutcome outcome = runner().scan(exe, request(target(), Duration.ofSeconds(30)));

        assertEquals(GauntletOutcome.Status.EXITED, outcome.status());
        assertEquals(0, outcome.exitCode());
        assertTrue(outcome.complete());
        assertNotNull(outcome.report());
        assertEquals(RiskLevel.HIGH, outcome.report().riskLevel());
        assertEquals(2, outcome.report().openFindings().size());
        assertTrue(outcome.runDir().startsWith(tmp.resolve("runs").resolve(GauntletRunner.RUNS_SUBDIR)));
        assertTrue(outcome.runDir().getFileName().toString().startsWith("project-"));
        assertTrue(outcome.outputTail().contains("fake gauntlet 0.2.0 scanning"));
    }

    @Test
    void argumentsArePassedAsAListWithoutAShell() throws Exception {
        Path weird = tmp.resolve("a b;$(touch PWNED)`id`'\"");
        Files.createDirectories(weird);
        Path exe = FakeGauntlet.exiting(tmp, FakeGauntlet.COMPLETE_WITH_FINDINGS, 0);
        GauntletScanRequest req = GauntletScanRequest.of(weird.toString(), true, List.of("semgrep", "trivy"),
                List.of("sonar"), "high", Duration.ofSeconds(30), Duration.ofHours(2));

        GauntletOutcome outcome = runner().scan(exe, req);

        List<String> args = Files.readAllLines(outcome.runDir().resolve("args.txt"));
        assertEquals(List.of("scan", weird.toRealPath().toString(), "--out", outcome.runDir().toString(), "--deep",
                "--only", "semgrep,trivy", "--skip", "sonar", "--fail-on", "high"), args);
        try (var files = Files.walk(tmp)) {
            assertTrue(files.noneMatch(p -> p.getFileName().toString().equals("PWNED")));
        }
    }

    @Test
    void exitOneWithIncompleteReportIsNotComplete() throws Exception {
        // Exit 1 (findings at fail_on) wins over exit 3 in gauntlet, so completeness must come from findings.json.
        String json = FakeGauntlet.COMPLETE_WITH_FINDINGS.replace("\"complete\": true", "\"complete\": false");
        Path exe = FakeGauntlet.exiting(tmp, json, 1);
        GauntletOutcome outcome = runner().scan(exe, request(target(), Duration.ofSeconds(30)));

        assertEquals(1, outcome.exitCode());
        assertFalse(outcome.complete());
        assertTrue(outcome.exitMeaning().startsWith("1:"));
    }

    @Test
    void exitThreeKeepsTheReportAndIsIncomplete() throws Exception {
        Path exe = FakeGauntlet.exiting(tmp, FakeGauntlet.INCOMPLETE_CLEAN, 3);
        GauntletOutcome outcome = runner().scan(exe, request(target(), Duration.ofSeconds(30)));

        assertEquals(3, outcome.exitCode());
        assertFalse(outcome.complete());
        assertEquals(List.of("sonar"), outcome.report().failedStages());
        assertEquals(RiskLevel.UNKNOWN, outcome.report().riskLevel());
        assertTrue(outcome.exitMeaning().contains("incomplete"));
    }

    @Test
    void exitCodesWithoutAReportAreReported() throws Exception {
        for (int code : new int[] {2, 4, 130}) {
            Path dir = Files.createDirectories(tmp.resolve("fake-" + code));
            Path exe = FakeGauntlet.exiting(dir, null, code);
            GauntletOutcome outcome = runner().scan(exe, request(target(), Duration.ofSeconds(30)));

            assertEquals(GauntletOutcome.Status.EXITED, outcome.status());
            assertEquals(code, outcome.exitCode());
            assertNull(outcome.report());
            assertFalse(outcome.complete());
            assertTrue(outcome.exitMeaning().startsWith(code + ":"), outcome.exitMeaning());
            assertTrue(outcome.outputTail().contains("error: something went wrong"), outcome.outputTail().toString());
        }
    }

    @Test
    void exitZeroFromALegacyGauntletUsesFailedStages() throws Exception {
        Path exe = FakeGauntlet.exiting(tmp, FakeGauntlet.LEGACY_CLEAN, 0);
        GauntletOutcome outcome = runner().scan(exe, request(target(), Duration.ofSeconds(30)));

        assertNull(outcome.report().complete());
        assertTrue(outcome.complete());
        assertEquals(RiskLevel.CLEAN, outcome.report().riskLevel());
    }

    @Test
    void timeoutStopsTheWholeProcessTree() throws Exception {
        Path exe = FakeGauntlet.hanging(tmp);
        long start = System.nanoTime();
        GauntletOutcome outcome = runner().scan(exe, request(target(), Duration.ofSeconds(2)));
        long seconds = TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - start);

        assertEquals(GauntletOutcome.Status.TIMED_OUT, outcome.status());
        assertNull(outcome.exitCode());
        assertNull(outcome.report());
        assertFalse(outcome.complete());
        assertTrue(outcome.exitMeaning().startsWith("timed out"));
        assertTrue(seconds < 15, "took " + seconds + " s");
        long childPid = Long.parseLong(Files.readString(outcome.runDir().resolve("child.pid")).strip());
        Optional<ProcessHandle> child = ProcessHandle.of(childPid);
        assertTrue(child.isEmpty() || !child.get().isAlive(), "child process " + childPid + " survived");
    }

    @Test
    void stopAllStopsARunningScan() throws Exception {
        Path exe = FakeGauntlet.hanging(tmp);
        GauntletRunner runner = runner();
        Path t = target();
        CompletableFuture<GauntletOutcome> running = CompletableFuture.supplyAsync(() -> {
            try {
                return runner.scan(exe, request(t, Duration.ofMinutes(5)));
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
        Path base = tmp.resolve("runs").resolve(GauntletRunner.RUNS_SUBDIR);
        Path pidFile = null;
        for (int i = 0; i < 100 && pidFile == null; i++) {
            Thread.sleep(100);
            if (Files.isDirectory(base)) {
                try (var dirs = Files.list(base)) {
                    pidFile = dirs.map(d -> d.resolve("child.pid")).filter(Files::isRegularFile).findFirst().orElse(null);
                }
            }
        }
        assertNotNull(pidFile, "fake never started");
        long childPid = Long.parseLong(Files.readString(pidFile).strip());

        runner.stopAll();

        GauntletOutcome outcome = running.get(20, TimeUnit.SECONDS);
        assertEquals(GauntletOutcome.Status.EXITED, outcome.status());
        assertFalse(outcome.complete());
        Optional<ProcessHandle> child = ProcessHandle.of(childPid);
        assertTrue(child.isEmpty() || !child.get().isAlive(), "child process " + childPid + " survived");
    }

    @Test
    void onlyOneScanRunsAtATime() throws Exception {
        Path exe = FakeGauntlet.slow(tmp, 3);
        GauntletRunner runner = runner();
        Path t = target();
        CompletableFuture<GauntletOutcome> first = CompletableFuture.supplyAsync(() -> {
            try {
                return runner.scan(exe, request(t, Duration.ofSeconds(30)));
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
        Thread.sleep(500);
        assertThrows(GauntletRunner.BusyException.class, () -> runner.scan(exe, request(t, Duration.ofSeconds(30))));
        assertEquals(1, first.get(30, TimeUnit.SECONDS).exitCode());
        // free again afterwards
        assertEquals(1, runner.scan(exe, request(t, Duration.ofSeconds(30))).exitCode());
    }

    @Test
    void labelIsSafeForADirectoryName() {
        assertEquals("a_b_c", GauntletRunner.label(Path.of("/x/a b;c")));
        assertEquals("t.hidden", GauntletRunner.label(Path.of("/x/.hidden")));
        assertEquals(40, GauntletRunner.label(Path.of("/x/" + "n".repeat(80))).length());
    }
}
