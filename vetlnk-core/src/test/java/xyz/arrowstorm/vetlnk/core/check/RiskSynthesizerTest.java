package xyz.arrowstorm.vetlnk.core.check;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import xyz.arrowstorm.vetlnk.core.model.DnsblResult;
import xyz.arrowstorm.vetlnk.core.model.DomainInfo;
import xyz.arrowstorm.vetlnk.core.model.FileInfo;
import xyz.arrowstorm.vetlnk.core.model.HeuristicFinding;
import xyz.arrowstorm.vetlnk.core.model.Hop;
import xyz.arrowstorm.vetlnk.core.model.RiskLevel;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;

/** Port of the Python tool's tests/test_risk.py. */
class RiskSynthesizerTest {

    private static ScanResult baseResult() {
        String url = "https://example.com/";
        ScanResult result = new ScanResult(url);
        result.setFinalUrl(url);
        result.setHops(List.of(new Hop(url, 200, java.util.Map.of(), 5, null, null, null, null, null)));
        return result;
    }

    @Test
    void noSignalsIsUnknownNotClean() {
        ScanResult result = new ScanResult("https://example.com/");
        RiskSynthesizer.synthesize(result);
        assertEquals(RiskLevel.UNKNOWN, result.getRiskLevel());
    }

    @Test
    void cleanWhenOnlyNegativeSignalsPresent() {
        ScanResult result = baseResult();
        result.setDomainInfo(new DomainInfo("example.com", "2000-01-01", 9000, null, null));
        result.setDnsblResults(List.of(DnsblResult.notListed("Spamhaus DBL")));
        RiskSynthesizer.synthesize(result);
        assertEquals(RiskLevel.CLEAN, result.getRiskLevel());
    }

    @Test
    void dnsblListingPushesToHighRisk() {
        ScanResult result = baseResult();
        result.setDnsblResults(List.of(new DnsblResult("Spamhaus DBL", true, "127.0.1.4", null)));
        RiskSynthesizer.synthesize(result);
        assertEquals(RiskLevel.HIGH, result.getRiskLevel());
        assertTrue(result.getRiskReasons().stream().anyMatch(r -> r.contains("Spamhaus DBL")));
    }

    @Test
    void freshDomainRaisesRisk() {
        ScanResult result = baseResult();
        result.setDomainInfo(new DomainInfo("example.com", "2026-07-10", 2, null, null));
        RiskSynthesizer.synthesize(result);
        assertNotEquals(RiskLevel.CLEAN, result.getRiskLevel());
        assertTrue(List.of(RiskLevel.LOW, RiskLevel.SUSPICIOUS, RiskLevel.HIGH).contains(result.getRiskLevel()));
    }

    @Test
    void fileTypeMismatchPushesToHighRisk() {
        ScanResult result = baseResult();
        result.setFileInfo(new FileInfo("invoice.pdf", "application/pdf", 51200L,
                "Windows PE executable (.exe/.dll/.scr/.com)", null, true, "This is a Windows executable.", null));
        RiskSynthesizer.synthesize(result);
        assertEquals(RiskLevel.HIGH, result.getRiskLevel());
    }

    @Test
    void heuristicSeverityWeightsAccumulate() {
        ScanResult result = baseResult();
        result.setHeuristics(List.of(
                HeuristicFinding.hit("ip_literal_url", "raw IP", "medium"),
                HeuristicFinding.hit("suspicious_tld", "bad tld", "low")));
        RiskSynthesizer.synthesize(result);
        assertTrue(List.of(RiskLevel.LOW, RiskLevel.SUSPICIOUS).contains(result.getRiskLevel()));
        assertEquals(2, result.getRiskReasons().size());
    }
}
