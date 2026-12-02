package xyz.arrowstorm.vetlnk.gauntlet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class GauntletLocatorAndRunsTest {

    @TempDir
    Path tmp;

    @Test
    void findsGauntletOnPath() throws Exception {
        Path exe = FakeGauntlet.exiting(tmp, null, 0);
        GauntletLocator locator = new GauntletLocator(Map.of("PATH", "/nonexistent:" + exe.getParent()));
        assertEquals(Optional.of(exe), locator.find());
    }

    @Test
    void explicitBinaryWinsOverPath() throws Exception {
        Path onPath = FakeGauntlet.exiting(tmp, null, 0);
        Path other = FakeGauntlet.exiting(Files.createDirectories(tmp.resolve("other")), null, 0);
        GauntletLocator locator = new GauntletLocator(Map.of("PATH", onPath.getParent().toString(),
                GauntletLocator.BIN_ENV, other.toString()));
        assertEquals(Optional.of(other), locator.find());
    }

    @Test
    void missingGauntletGivesAClearMessage() throws Exception {
        GauntletLocator none = new GauntletLocator(Map.of("PATH", tmp.toString()));
        assertTrue(none.find().isEmpty());
        assertTrue(none.notFoundMessage().contains("not installed"));
        assertTrue(none.notFoundMessage().contains("vet_link"));

        Path notExecutable = Files.writeString(tmp.resolve("gauntlet"), "#!/bin/sh\n");
        GauntletLocator bad = new GauntletLocator(Map.of(GauntletLocator.BIN_ENV, notExecutable.toString(),
                "PATH", tmp.toString()));
        assertTrue(bad.find().isEmpty());
        assertTrue(bad.notFoundMessage().contains(GauntletLocator.BIN_ENV));
        assertTrue(new GauntletLocator(Map.of(GauntletLocator.BIN_ENV, "relative/gauntlet")).find().isEmpty());
    }

    @Test
    void runsDirectoryFollowsGauntletsDefaults() {
        assertEquals(Path.of("/data/runs"), GauntletRuns.defaultRunsDir(Map.of(GauntletRuns.RUNS_ENV, "/data/runs")));
        assertEquals(Path.of("/xdg/gauntlet/runs"), GauntletRuns.defaultRunsDir(Map.of("XDG_DATA_HOME", "/xdg")));
        assertEquals(Path.of(System.getProperty("user.home"), ".local/share/gauntlet/runs"),
                GauntletRuns.defaultRunsDir(Map.of("XDG_DATA_HOME", "relative")));
    }

    private Path run(Path runs, String rel, String json, long epochSeconds) throws Exception {
        Path dir = Files.createDirectories(runs.resolve(rel));
        Path f = Files.writeString(dir.resolve("findings.json"), json);
        Files.setLastModifiedTime(f, FileTime.from(Instant.ofEpochSecond(epochSeconds)));
        return dir;
    }

    @Test
    void listsRunsNewestFirstWithFilterAndLimit() throws Exception {
        Path runs = tmp.resolve("runs");
        Path oldest = run(runs, "old/20261120-100000", FakeGauntlet.LEGACY_CLEAN, 1_000);
        Path middle = run(runs, "sample/20261202-090000", FakeGauntlet.COMPLETE_WITH_FINDINGS, 2_000);
        Path newest = run(runs, "vetlnk-mcp/sample-20261202-090500-123", FakeGauntlet.INCOMPLETE_CLEAN, 3_000);
        Path broken = run(runs, "junk/1", "{not json", 500);
        Files.createSymbolicLink(runs.resolve("sample").resolve("latest"), middle.getFileName());

        List<GauntletRuns.Run> all = GauntletRuns.list(runs, null, 20);
        assertEquals(List.of(newest, middle, oldest, broken), all.stream().map(GauntletRuns.Run::runDir).toList());
        assertNull(all.get(3).report());
        assertNotNull(all.get(3).error());

        List<GauntletRuns.Run> sample = GauntletRuns.list(runs, "sample", 20);
        assertEquals(List.of(newest, middle), sample.stream().map(GauntletRuns.Run::runDir).toList());
        assertEquals(List.of(newest), GauntletRuns.list(runs, null, 1).stream().map(GauntletRuns.Run::runDir).toList());
        assertEquals(List.of(), GauntletRuns.list(tmp.resolve("absent"), null, 5));
    }
}
