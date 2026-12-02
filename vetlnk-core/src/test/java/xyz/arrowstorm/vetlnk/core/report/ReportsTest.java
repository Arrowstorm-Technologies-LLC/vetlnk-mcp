package xyz.arrowstorm.vetlnk.core.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import xyz.arrowstorm.vetlnk.core.model.DnsblResult;
import xyz.arrowstorm.vetlnk.core.model.DomainInfo;
import xyz.arrowstorm.vetlnk.core.model.Hop;
import xyz.arrowstorm.vetlnk.core.model.RiskLevel;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;

/** Port of the Python tool's tests/test_report.py. */
class ReportsTest {

    private static ScanResult sampleResult() {
        ScanResult result = new ScanResult("https://example.com/");
        result.setFinalUrl("https://example.com/");
        result.setHops(List.of(new Hop("https://example.com/", 200, Map.of(), 12.3, "203.0.113.5", null, null, null, null)));
        result.setDomainInfo(new DomainInfo("example.com", "2000-01-01", 9000, null, null));
        result.setDnsblResults(List.of(DnsblResult.notListed("Spamhaus DBL")));
        result.setRiskLevel(RiskLevel.CLEAN);
        result.setRiskReasons(List.of("No notable risk signals detected."));
        return result;
    }

    @Test
    void renderTextDoesNotThrow() {
        String output = Reports.text(sampleResult());
        assertTrue(output.contains("Clean"));
        assertTrue(output.contains("example.com"));
    }

    @Test
    void toTreeSerializesEnumAsString() {
        JsonNode data = Reports.toTree(sampleResult());
        assertEquals("Clean", data.get("risk_level").asText());
        assertTrue(data.get("risk_level").isTextual());
    }

    @Test
    void jsonProducesValidJson() throws Exception {
        JsonNode payload = new ObjectMapper().readTree(Reports.json(List.of(sampleResult())));
        assertEquals(1, payload.size());
        assertEquals("Clean", payload.get(0).get("risk_level").asText());
        assertEquals("https://example.com/", payload.get(0).get("input_url").asText());
    }

    @Test
    void markdownContainsExpectedSections() {
        String text = Reports.markdown(List.of(sampleResult()));
        assertTrue(text.contains("# vetlnk report"));
        assertTrue(text.contains("**Risk level:** Clean"));
        assertTrue(text.contains("example.com"));
    }

    @Test
    void jsonRoundTripsThroughTheModel() {
        ScanResult original = sampleResult();
        ScanResult copy = Reports.fromTree(Reports.toTree(original));
        assertEquals(Reports.json(List.of(original)), Reports.json(List.of(copy)));
    }
}
