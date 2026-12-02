package xyz.arrowstorm.vetlnk.core.check;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import xyz.arrowstorm.vetlnk.core.model.DnsblResult;
import xyz.arrowstorm.vetlnk.core.model.FileInfo;
import xyz.arrowstorm.vetlnk.core.model.HeuristicFinding;
import xyz.arrowstorm.vetlnk.core.model.Hop;
import xyz.arrowstorm.vetlnk.core.model.ProviderVerdict;
import xyz.arrowstorm.vetlnk.core.model.RiskLevel;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;
import xyz.arrowstorm.vetlnk.core.util.Py;

/**
 * Turns collected signals into one rating. A weighted sum, not a black-box score: every point
 * added is tied to a human-readable reason so the report can explain itself.
 */
public final class RiskSynthesizer {

    private static final Map<String, Integer> SEVERITY_WEIGHTS = Map.of("high", 30, "medium", 15, "low", 5, "info", 0);

    private static final Set<String> EXECUTABLE_TRUE_TYPES = Set.of(
            "Windows PE executable (.exe/.dll/.scr/.com)",
            "Linux ELF executable/library",
            "Script with shebang (shell/interpreter)");

    private RiskSynthesizer() {
    }

    /** Sets {@code riskLevel} and {@code riskReasons} on the result in place. */
    public static void synthesize(ScanResult result) {
        int score = 0;
        List<String> reasons = new ArrayList<>();
        boolean hadAnySignal = false;

        for (Hop hop : result.getHops()) {
            if (hop.error() == null || hop.error().isEmpty()) {
                hadAnySignal = true;
            }
        }

        for (DnsblResult dnsbl : result.getDnsblResults()) {
            if (dnsbl.listed()) {
                hadAnySignal = true;
                score += 75;
                reasons.add("Listed on " + dnsbl.listName() + " (" + Py.str(dnsbl.detail()) + ").");
            }
        }

        if (result.getDomainInfo() != null && result.getDomainInfo().ageDays() != null) {
            hadAnySignal = true;
            int age = result.getDomainInfo().ageDays();
            if (age < 7) {
                score += 35;
                reasons.add("Domain registered only " + age + " day(s) ago — very freshly created.");
            } else if (age < 30) {
                score += 20;
                reasons.add("Domain registered " + age + " days ago — under the 30-day freshness threshold.");
            }
        }

        for (Hop hop : result.getHops()) {
            if (hop.tls() == null) {
                continue;
            }
            hadAnySignal = true;
            if (hop.tls().selfSigned()) {
                score += 25;
                reasons.add("Self-signed TLS certificate on " + hop.url() + ".");
            }
            if (hop.tls().sanMismatch()) {
                score += 20;
                reasons.add("TLS certificate SAN does not match hostname on " + hop.url() + ".");
            }
            if (hop.tls().ageDays() != null && hop.tls().ageDays() < 2) {
                score += 15;
                reasons.add("TLS certificate issued within the last 2 days on " + hop.url() + ".");
            }
        }

        for (HeuristicFinding finding : result.getHeuristics()) {
            if (finding.triggered()) {
                hadAnySignal = true;
                score += SEVERITY_WEIGHTS.getOrDefault(finding.severity(), 0);
                reasons.add(finding.detail());
            }
        }

        FileInfo file = result.getFileInfo();
        if (file != null) {
            hadAnySignal = true;
            if (file.typeMismatch()) {
                score += 75;
                reasons.add("Declared file '" + Py.str(file.declaredFilename()) + "' does not match its true type ("
                        + Py.str(file.trueType()) + ") — a common malware-delivery trick.");
            } else if (file.trueType() != null && EXECUTABLE_TRUE_TYPES.contains(file.trueType())) {
                score += 20;
                reasons.add("Link serves an executable file (" + file.trueType() + ").");
            }
        }

        for (ProviderVerdict verdict : result.getProviderVerdicts()) {
            if (!verdict.available()) {
                continue;
            }
            hadAnySignal = true;
            if (truthy(verdict.malicious())) {
                String ratio = truthy(verdict.totalEngines())
                        ? verdict.malicious() + "/" + verdict.totalEngines()
                        : String.valueOf(verdict.malicious());
                score += Math.min(50, 15 + verdict.malicious() * 5);
                reasons.add(verdict.provider() + " flagged as malicious by " + ratio + " engines.");
            } else if (truthy(verdict.suspicious())) {
                score += 15;
                reasons.add(verdict.provider() + " flagged as suspicious by " + verdict.suspicious() + " engine(s).");
            }
        }

        if (result.getDetonation() != null && result.getDetonation().verdict() != null
                && !result.getDetonation().verdict().isEmpty()) {
            hadAnySignal = true;
            if (Py.lower(result.getDetonation().verdict()).contains("malicious")) {
                score += 40;
                reasons.add("Detonation verdict: " + result.getDetonation().verdict() + ".");
            }
        }

        if (!hadAnySignal) {
            result.setRiskLevel(RiskLevel.UNKNOWN);
            result.setRiskReasons(reasons.isEmpty() ? List.of("Not enough data was gathered to form a rating.") : reasons);
            return;
        }

        RiskLevel level;
        if (score >= 70) {
            level = RiskLevel.HIGH;
        } else if (score >= 40) {
            level = RiskLevel.SUSPICIOUS;
        } else if (score >= 15) {
            level = RiskLevel.LOW;
        } else {
            level = RiskLevel.CLEAN;
            if (reasons.isEmpty()) {
                reasons.add("No notable risk signals detected.");
            }
        }
        result.setRiskLevel(level);
        result.setRiskReasons(reasons);
    }

    /** Python truthiness for an optional int: None and 0 are false. */
    private static boolean truthy(Integer value) {
        return value != null && value != 0;
    }
}
