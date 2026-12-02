package xyz.arrowstorm.vetlnk.gauntlet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import org.junit.jupiter.api.Test;
import xyz.arrowstorm.vetlnk.core.model.HeuristicFinding;
import xyz.arrowstorm.vetlnk.core.model.RiskLevel;

class GauntletReportTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static GauntletReport parse(String json) throws Exception {
        return GauntletReport.parse(JSON.readTree(json));
    }

    @Test
    void parsesTheFieldsThatMatter() throws Exception {
        GauntletReport r = parse(FakeGauntlet.INCOMPLETE_CLEAN);
        assertEquals("sample", r.name());
        assertEquals("0.2.0", r.version());
        assertEquals("/x/sample/.gauntlet.toml", r.config());
        assertEquals(Boolean.FALSE, r.complete());
        assertEquals(List.of("sonar"), r.failedStages());
        assertEquals(List.of("semgrep: 2 file(s) skipped (timeout)"), r.incomplete());
        assertEquals(List.of("accept rule #1 matches everything"), r.warnings());
        assertEquals("server down", r.stages().get(0).error());
        assertEquals(0, r.summary().get("critical"));
    }

    @Test
    void acceptedFindingsAreNotOpen() throws Exception {
        GauntletReport r = parse(FakeGauntlet.COMPLETE_WITH_FINDINGS);
        assertEquals(3, r.findings().size());
        assertEquals(2, r.openFindings().size());
        assertEquals(1, r.accepted());
        assertEquals("app.py:24", r.openFindings().get(1).location());
        assertEquals("requirements.txt", r.openFindings().get(0).location());
        assertNull(r.openFindings().get(0).line());
    }

    @Test
    void mapsIntoHeuristicFindings() throws Exception {
        List<HeuristicFinding> mapped = parse(FakeGauntlet.COMPLETE_WITH_FINDINGS).toHeuristicFindings();
        assertEquals(2, mapped.size());
        HeuristicFinding critical = mapped.get(0);
        assertEquals("gauntlet:trivy:CVE-2020-14343", critical.name());
        assertEquals("high", critical.severity());
        assertTrue(critical.triggered());
        assertEquals("critical: pyyaml 5.3: arbitrary code execution (requirements.txt)", critical.detail());
        assertEquals("medium", mapped.get(1).severity());
    }

    @Test
    void riskLevelFollowsTheWorstOpenFinding() throws Exception {
        assertEquals(RiskLevel.HIGH, parse(FakeGauntlet.COMPLETE_WITH_FINDINGS).riskLevel());
        String mediumOnly = FakeGauntlet.COMPLETE_WITH_FINDINGS.replace("\"severity\": \"critical\"", "\"severity\": \"low\"");
        assertEquals(RiskLevel.SUSPICIOUS, parse(mediumOnly).riskLevel());
        String lowOnly = mediumOnly.replace("\"severity\": \"medium\"", "\"severity\": \"info\"");
        assertEquals(RiskLevel.LOW, parse(lowOnly).riskLevel());
        // Nothing found: clean only if the scan covered everything.
        assertEquals(RiskLevel.UNKNOWN, parse(FakeGauntlet.INCOMPLETE_CLEAN).riskLevel());
        String completeClean = FakeGauntlet.INCOMPLETE_CLEAN.replace("\"complete\": false", "\"complete\": true");
        assertEquals(RiskLevel.CLEAN, parse(completeClean).riskLevel());
    }

    @Test
    void legacyFilesDeriveCoverageFromStages() throws Exception {
        GauntletReport clean = parse(FakeGauntlet.LEGACY_CLEAN);
        assertNull(clean.complete());
        assertTrue(clean.coverageComplete());
        GauntletReport failed = parse(FakeGauntlet.LEGACY_CLEAN.replace("\"status\": \"ok\"", "\"status\": \"failed\""));
        assertEquals(List.of("semgrep"), failed.failedStages());
        assertFalse(failed.coverageComplete());
        assertEquals(RiskLevel.UNKNOWN, failed.riskLevel());
    }

    @Test
    void rejectsNonObjects() {
        assertThrows(IllegalArgumentException.class, () -> parse("[1, 2]"));
    }

    @Test
    void exitMeaningsCoverTheDocumentedCodes() {
        for (int code : new int[] {0, 1, 2, 3, 4, 130}) {
            assertTrue(GauntletOutcome.meaning(code).startsWith(code + ": "));
            assertFalse(GauntletOutcome.meaning(code).contains("unexpected"));
        }
        assertTrue(GauntletOutcome.meaning(143).contains("unexpected"));
    }
}
