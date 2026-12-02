package xyz.arrowstorm.vetlnk.gauntlet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class GauntletScanRequestTest {

    private static final Duration MAX = Duration.ofHours(2);

    @TempDir
    Path tmp;

    private static String rejected(String path) {
        return assertThrows(IllegalArgumentException.class,
                () -> GauntletScanRequest.of(path, false, List.of(), List.of(), null, Duration.ofSeconds(60), MAX))
                .getMessage();
    }

    @Test
    void acceptsAnAbsoluteDirectoryAndResolvesSymlinks() throws Exception {
        Path real = Files.createDirectories(tmp.resolve("real"));
        Path link = Files.createSymbolicLink(tmp.resolve("link"), real);
        GauntletScanRequest req = GauntletScanRequest.of(link + "/../link/", false, List.of(), List.of(), null,
                Duration.ofSeconds(60), MAX);
        assertEquals(real.toRealPath(), req.target());
    }

    @Test
    void acceptsARegularFile() throws Exception {
        Path file = Files.writeString(tmp.resolve("setup.exe"), "MZ");
        assertEquals(file.toRealPath(), GauntletScanRequest.of(file.toString(), false, null, null, "",
                Duration.ofSeconds(1), MAX).target());
    }

    @Test
    void expandsTheHomeDirectory() {
        GauntletScanRequest req = GauntletScanRequest.of("~", false, List.of(), List.of(), null, Duration.ofSeconds(1), MAX);
        assertEquals(Path.of(System.getProperty("user.home")).normalize(), req.target().normalize());
    }

    @Test
    void rejectsBadPaths() throws Exception {
        assertTrue(rejected("").contains("non-empty"));
        assertTrue(rejected("relative/dir").contains("must be absolute"));
        assertTrue(rejected("-rf").contains("must be absolute"));
        assertTrue(rejected("--out=/tmp/x").contains("must be absolute"));
        assertTrue(rejected(tmp.resolve("missing").toString()).contains("No such file"));
        assertTrue(rejected("/").contains("root"));
        assertTrue(rejected(tmp + "/a\nb").contains("control characters"));
        assertTrue(rejected(tmp + "/a\u0000b").contains("control characters"));
        Path fifo = tmp.resolve("fifo");
        Process mk = new ProcessBuilder("mkfifo", fifo.toString()).start();
        if (mk.waitFor() == 0) {
            assertTrue(rejected(fifo.toString()).contains("directory or a regular file"));
        }
    }

    @Test
    void validatesStagesFailOnAndTimeout() throws Exception {
        String dir = Files.createDirectories(tmp.resolve("p")).toString();
        GauntletScanRequest ok = GauntletScanRequest.of(dir, false, List.of(" Semgrep ", "semgrep", "trivy"),
                List.of("capa"), "HIGH", Duration.ofSeconds(5), MAX);
        assertEquals(List.of("semgrep", "trivy"), ok.only());
        assertEquals("high", ok.failOn());

        assertTrue(assertThrows(IllegalArgumentException.class, () -> GauntletScanRequest.of(dir, false,
                List.of("semgrep;rm"), List.of(), null, Duration.ofSeconds(5), MAX)).getMessage().contains("Unknown stage"));
        assertTrue(assertThrows(IllegalArgumentException.class, () -> GauntletScanRequest.of(dir, false,
                List.of(), List.of("--deep"), null, Duration.ofSeconds(5), MAX)).getMessage().contains("Unknown stage"));
        assertTrue(assertThrows(IllegalArgumentException.class, () -> GauntletScanRequest.of(dir, false,
                List.of(), List.of(), "severe", Duration.ofSeconds(5), MAX)).getMessage().contains("fail_on"));
        assertThrows(IllegalArgumentException.class, () -> GauntletScanRequest.of(dir, false,
                List.of(), List.of(), null, Duration.ZERO, MAX));
        assertTrue(assertThrows(IllegalArgumentException.class, () -> GauntletScanRequest.of(dir, false,
                List.of(), List.of(), null, Duration.ofHours(3), MAX)).getMessage().contains("at most 7200"));
    }

    @Test
    void minimalArgumentsHaveNoOptionalFlags() throws Exception {
        Path dir = Files.createDirectories(tmp.resolve("p"));
        GauntletScanRequest req = GauntletScanRequest.of(dir.toString(), false, List.of(), List.of(), null,
                Duration.ofSeconds(5), MAX);
        assertEquals(List.of("scan", dir.toRealPath().toString(), "--out", "/runs/x"), req.arguments(Path.of("/runs/x")));
    }
}
