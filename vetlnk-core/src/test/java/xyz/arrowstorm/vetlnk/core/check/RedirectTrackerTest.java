package xyz.arrowstorm.vetlnk.core.check;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import xyz.arrowstorm.vetlnk.core.TestHttpServer;
import xyz.arrowstorm.vetlnk.core.model.Hop;
import xyz.arrowstorm.vetlnk.core.util.HttpSupport;

/** Port of the Python tool's tests/test_redirects.py, against a real local HTTP server. */
class RedirectTrackerTest {

    private TestHttpServer server;
    private RedirectTracker tracker;

    @BeforeEach
    void setUp() {
        server = new TestHttpServer();
        // No real DNS, TLS or ASN lookups in tests, as in the Python suite's _patch_no_network.
        tracker = new RedirectTracker(HttpSupport.newClient(false, Duration.ofSeconds(5)), Duration.ofSeconds(5),
                host -> "203.0.113.10", host -> null, ip -> new AsnLookup.Asn(null, null));
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    @Test
    void followsManualRedirectChain() {
        server.route("/a", ex -> TestHttpServer.respond(ex, 302, Map.of("Location", "/b"), new byte[0]));
        server.route("/b", ex -> TestHttpServer.respond(ex, 200, Map.of(), "ok"));

        List<Hop> hops = tracker.follow(server.url("/a"));

        assertEquals(List.of(server.url("/a"), server.url("/b")), hops.stream().map(Hop::url).toList());
        assertEquals(302, hops.get(0).statusCode());
        assertEquals(200, hops.get(1).statusCode());
        assertEquals("203.0.113.10", hops.get(0).ip());
    }

    @Test
    void noRedirectSingleHop() {
        server.route("/", ex -> TestHttpServer.respond(ex, 200, Map.of(), "ok"));

        List<Hop> hops = tracker.follow(server.url("/"));

        assertEquals(1, hops.size());
        assertEquals(200, hops.get(0).statusCode());
    }

    @Test
    void redirectLoopIsDetectedAndStopped() {
        server.route("/a", ex -> TestHttpServer.respond(ex, 302, Map.of("Location", "/b"), new byte[0]));
        server.route("/b", ex -> TestHttpServer.respond(ex, 302, Map.of("Location", "/a"), new byte[0]));

        List<Hop> hops = tracker.follow(server.url("/a"));

        assertEquals("redirect loop detected", hops.get(hops.size() - 1).error());
        assertTrue(hops.size() <= RedirectTracker.MAX_HOPS + 1);
    }

    @Test
    void responseBodyIsNeverReadDuringRedirectTracking() {
        // A body that would take about 60 seconds to send. Recording the hop must not wait for it
        // (the Python suite proves the same thing with a body iterator that fails if touched).
        AtomicLong written = new AtomicLong();
        server.route("/file.bin", ex -> {
            ex.getResponseHeaders().add("content-type", "application/octet-stream");
            ex.sendResponseHeaders(200, 200L * 100_000);
            try (OutputStream out = ex.getResponseBody()) {
                byte[] chunk = new byte[100_000];
                for (int i = 0; i < 200; i++) {
                    out.write(chunk);
                    out.flush();
                    written.addAndGet(chunk.length);
                    Thread.sleep(300);
                }
            } catch (IOException | InterruptedException expected) {
                // the tracker hung up without reading, as it should
            }
        });

        long start = System.nanoTime();
        List<Hop> hops = tracker.follow(server.url("/file.bin"));
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;

        assertEquals(1, hops.size());
        assertEquals(200, hops.get(0).statusCode());
        assertTrue(elapsedMs < 5_000, "hop took " + elapsedMs + " ms, so the body was being read");
    }

    @Test
    void connectionErrorRecordedOnHop() throws IOException {
        int closedPort;
        try (ServerSocket socket = new ServerSocket(0)) {
            closedPort = socket.getLocalPort();
        }

        List<Hop> hops = tracker.follow("http://127.0.0.1:" + closedPort + "/");

        assertEquals(1, hops.size());
        assertNotNull(hops.get(0).error());
    }
}
