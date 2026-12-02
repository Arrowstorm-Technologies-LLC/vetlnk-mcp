package xyz.arrowstorm.vetlnk.core.provider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import xyz.arrowstorm.vetlnk.core.TestHttpServer;
import xyz.arrowstorm.vetlnk.core.model.ProviderVerdict;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;
import xyz.arrowstorm.vetlnk.core.util.HttpSupport;

/** VirusTotal and urlscan.io clients against a local stand-in for their APIs. */
class ProvidersTest {

    private TestHttpServer server;
    private VirusTotal vt;
    private UrlScan urlscan;

    @BeforeEach
    void setUp() {
        server = new TestHttpServer();
        HttpClient client = HttpSupport.newClient(false, Duration.ofSeconds(5));
        vt = new VirusTotal(client, server.url("/vt"), Duration.ofSeconds(5));
        urlscan = new UrlScan(client, server.url("/us"), Duration.ofSeconds(5));
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    @Test
    void urlIdIsUnpaddedUrlSafeBase64() {
        assertEquals("aHR0cHM6Ly9leGFtcGxlLmNvbS8", VirusTotal.urlId("https://example.com/"));
    }

    @Test
    void virusTotalStatsAreSummed() {
        server.route("/vt/urls/", ex -> {
            assertEquals("k", ex.getRequestHeaders().getFirst("x-apikey"));
            TestHttpServer.respond(ex, 200, Map.of(), """
                    {"data":{"attributes":{"last_analysis_stats":
                      {"malicious":3,"suspicious":1,"harmless":60,"undetected":20,"timeout":0}}}}""");
        });
        ProviderVerdict v = vt.queryUrl("https://example.com/", "k");
        assertEquals(3, v.malicious());
        assertEquals(84, v.totalEngines());
        assertTrue(v.permalink().endsWith("/gui/url/aHR0cHM6Ly9leGFtcGxlLmNvbS8"));
    }

    @Test
    void virusTotalNotFoundIsANoteNotAnError() {
        server.route("/vt/urls/", ex -> TestHttpServer.respond(ex, 404, Map.of(), "{}"));
        ProviderVerdict v = vt.queryUrl("https://example.com/", "k");
        assertEquals("URL not previously scanned by VirusTotal.", v.note());
        assertTrue(v.available());
    }

    @Test
    void urlscanUsesTheLatestPriorScan() {
        server.route("/us/search/", ex -> TestHttpServer.respond(ex, 200, Map.of(), """
                {"results":[{"verdicts":{"overall":{"malicious":true}},"result":"https://urlscan.io/result/x/",
                             "screenshot":"https://urlscan.io/screenshots/x.png"}]}"""));
        ProviderVerdict v = urlscan.searchUrl("https://example.com/", "k");
        assertEquals(1, v.malicious());
        assertEquals("https://urlscan.io/screenshots/x.png", v.screenshotUrl());
    }

    @Test
    void missingKeysAreNotedAndNothingIsCalled() {
        EnhancedChecks checks = new EnhancedChecks(name -> null, vt, urlscan);
        ScanResult result = new ScanResult("https://example.com/");
        checks.run(result);
        assertEquals(2, result.getProviderVerdicts().size());
        result.getProviderVerdicts().forEach(v -> {
            assertFalse(v.available());
            assertNotNull(v.note());
        });
    }
}
