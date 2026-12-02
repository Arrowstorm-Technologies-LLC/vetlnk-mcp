package xyz.arrowstorm.vetlnk.core.scan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import xyz.arrowstorm.vetlnk.core.model.DnsblResult;
import xyz.arrowstorm.vetlnk.core.model.DomainInfo;
import xyz.arrowstorm.vetlnk.core.model.Hop;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;

/** Port of the Python tool's tests/test_scanner.py, plus stage-isolation checks. */
class ScannerTest {

    @Test
    void normalizeAddsHttpsWhenSchemeMissing() {
        Scanner.Normalized n = Scanner.normalize("arrowstorm.xyz");
        assertEquals("https://arrowstorm.xyz", n.url());
        assertNotNull(n.note());
        assertTrue(n.note().contains("arrowstorm.xyz"));
    }

    @Test
    void normalizeAddsHttpsForBareHostWithPath() {
        Scanner.Normalized n = Scanner.normalize("arrowstorm.xyz/path?q=1");
        assertEquals("https://arrowstorm.xyz/path?q=1", n.url());
        assertNotNull(n.note());
    }

    @Test
    void normalizeLeavesExplicitHttpSchemeAlone() {
        Scanner.Normalized n = Scanner.normalize("http://arrowstorm.xyz");
        assertEquals("http://arrowstorm.xyz", n.url());
        assertNull(n.note());
    }

    @Test
    void normalizeLeavesExplicitHttpsSchemeAlone() {
        Scanner.Normalized n = Scanner.normalize("https://arrowstorm.xyz");
        assertEquals("https://arrowstorm.xyz", n.url());
        assertNull(n.note());
    }

    @Test
    void normalizeDoesNotMangleANonHttpScheme() {
        Scanner.Normalized n = Scanner.normalize("ftp://arrowstorm.xyz");
        assertEquals("ftp://arrowstorm.xyz", n.url());
        assertNull(n.note());
    }

    @Test
    void scanUrlNormalizesBareDomainBeforeScanning() {
        Map<String, String> captured = new HashMap<>();
        Scanner scanner = new Scanner(
                url -> {
                    captured.put("redirects", url);
                    return List.of();
                },
                domain -> {
                    captured.put("whois_domain", domain);
                    return new DomainInfo(domain, null, null, null, null);
                },
                domain -> {
                    captured.put("dnsbl_domain", domain);
                    return List.of(DnsblResult.notListed("test"));
                },
                url -> null);

        ScanResult result = scanner.scan("arrowstorm.xyz");

        assertEquals("https://arrowstorm.xyz", captured.get("redirects"));
        assertEquals("arrowstorm.xyz", captured.get("whois_domain"));
        assertEquals("arrowstorm.xyz", captured.get("dnsbl_domain"));
        assertEquals("https://arrowstorm.xyz", result.getFinalUrl());
        assertTrue(result.getScanErrors().stream().anyMatch(e -> e.contains("assuming https://")));
    }

    @Test
    void failingStageIsRecordedAndTheScanContinues() {
        Scanner scanner = new Scanner(
                url -> List.of(Hop.of(url, 200)),
                domain -> {
                    throw new IllegalStateException("rdap down");
                },
                domain -> List.of(DnsblResult.notListed("z")),
                url -> {
                    throw new IllegalStateException("probe broke");
                });

        ScanResult result = scanner.scan("https://example.com/");

        assertTrue(result.getScanErrors().contains("WHOIS lookup failed: rdap down"));
        assertTrue(result.getScanErrors().contains("file probe failed: probe broke"));
        assertEquals(8, result.getHeuristics().size());
        assertEquals(1, result.getDnsblResults().size());
    }

    @Test
    void ipLiteralHostSkipsDomainLookups() {
        Scanner scanner = new Scanner(url -> List.of(Hop.of(url, 404)),
                domain -> {
                    throw new AssertionError("WHOIS must not run for an IP host");
                },
                domain -> {
                    throw new AssertionError("DNSBL must not run for an IP host");
                },
                url -> {
                    throw new AssertionError("no probe after a 4xx final hop");
                });

        ScanResult result = scanner.scan("http://8.8.8.8/x");

        assertTrue(result.getScanErrors().get(0).startsWith("Host is a raw IP address"));
        assertNull(result.getFileInfo());
    }
}
