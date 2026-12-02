package xyz.arrowstorm.vetlnk.core.check;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import xyz.arrowstorm.vetlnk.core.TestHttpServer;
import xyz.arrowstorm.vetlnk.core.model.FileInfo;
import xyz.arrowstorm.vetlnk.core.util.HttpSupport;

/** Port of the Python tool's tests/test_filetype.py, against a real local HTTP server. */
class FileTypeProbeTest {

    private TestHttpServer server;
    private FileTypeProbe probe;

    @BeforeEach
    void setUp() {
        server = new TestHttpServer();
        probe = new FileTypeProbe(HttpSupport.newClient(true, Duration.ofSeconds(5)), Duration.ofSeconds(5));
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    private static byte[] withPadding(byte[] prefix, int padding) {
        byte[] out = Arrays.copyOf(prefix, prefix.length + padding);
        return out;
    }

    @Test
    void trueTypeMismatchDetectedForPeDisguisedAsPdf() {
        server.route("/invoice.pdf", ex -> TestHttpServer.respond(ex, "HEAD".equals(ex.getRequestMethod()) ? 200 : 206,
                Map.of("content-type", "application/pdf"),
                withPadding(new byte[] {'M', 'Z', (byte) 0x90, 0, 3, 0, 0, 0}, 40)));

        FileInfo info = probe.probe(server.url("/invoice.pdf"));

        assertNotNull(info);
        assertEquals("Windows PE executable (.exe/.dll/.scr/.com)", info.trueType());
        assertTrue(info.typeMismatch());
        assertEquals("invoice.pdf", info.declaredFilename());
    }

    @Test
    void matchingDeclaredAndTrueTypeNotFlagged() {
        server.route("/report.pdf", ex -> TestHttpServer.respond(ex, "HEAD".equals(ex.getRequestMethod()) ? 200 : 206,
                Map.of("content-type", "application/pdf"), withPadding("%PDF-1.4\n".getBytes(), 40)));

        FileInfo info = probe.probe(server.url("/report.pdf"));

        assertNotNull(info);
        assertEquals("PDF document", info.trueType());
        assertEquals(false, info.typeMismatch());
    }

    @Test
    void htmlPageIsNotTreatedAsAFileDownload() {
        server.route("/", ex -> TestHttpServer.respond(ex, 200, Map.of("content-type", "text/html; charset=utf-8"),
                "<html></html>"));
        assertNull(probe.probe(server.url("/")));
    }

    @Test
    void unrecognizedBinaryReturnsNull() {
        byte[] body = new byte[40];
        for (int i = 0; i < body.length; i++) {
            body[i] = (byte) (i % 4 + 1);
        }
        server.route("/data.bin", ex -> TestHttpServer.respond(ex, "HEAD".equals(ex.getRequestMethod()) ? 200 : 206,
                Map.of("content-type", "application/octet-stream"), body));
        assertNull(probe.probe(server.url("/data.bin")));
    }

    @Test
    void rangeIgnoringServerDoesNotForceAFullDownload() {
        // The server ignores Range and tries to stream ~800 MB. The probe must stop after its
        // 256-byte cap; the server can only push what fits in socket buffers before it blocks.
        long total = 100_000L * 8192;
        AtomicLong written = new AtomicLong();
        server.route("/payload.exe", ex -> {
            ex.getResponseHeaders().add("content-type", "application/octet-stream");
            if ("HEAD".equals(ex.getRequestMethod())) {
                ex.sendResponseHeaders(200, -1);
                return;
            }
            ex.sendResponseHeaders(206, total);
            try (OutputStream out = ex.getResponseBody()) {
                byte[] first = withPadding(new byte[] {'M', 'Z', (byte) 0x90, 0}, 60);
                out.write(first);
                written.addAndGet(first.length);
                byte[] chunk = new byte[8192];
                Arrays.fill(chunk, (byte) 'A');
                for (int i = 0; i < 100_000; i++) {
                    out.write(chunk);
                    written.addAndGet(chunk.length);
                }
            } catch (IOException expected) {
                // the probe hung up, as it should
            }
        });

        FileInfo info = probe.probe(server.url("/payload.exe"));

        assertNotNull(info);
        assertEquals("Windows PE executable (.exe/.dll/.scr/.com)", info.trueType());
        assertTrue(written.get() < total / 10, "server managed to send " + written.get() + " bytes");
    }
}
