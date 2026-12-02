package xyz.arrowstorm.vetlnk.core.report;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.node.ArrayNode;
import java.util.ArrayList;
import java.util.List;
import xyz.arrowstorm.vetlnk.core.model.DnsblResult;
import xyz.arrowstorm.vetlnk.core.model.DomainInfo;
import xyz.arrowstorm.vetlnk.core.model.FileInfo;
import xyz.arrowstorm.vetlnk.core.model.Hop;
import xyz.arrowstorm.vetlnk.core.model.ProviderVerdict;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;
import xyz.arrowstorm.vetlnk.core.util.Py;
import xyz.arrowstorm.vetlnk.core.util.PyJson;

/** JSON, Markdown and plain-text renderings of scan results, matching the Python tool's formats. */
public final class Reports {

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .setPropertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private Reports() {
    }

    /** The mapper used for report JSON (snake_case keys, nulls included). */
    public static ObjectMapper mapper() {
        return MAPPER;
    }

    /** Same shape as the Python tool's {@code report.to_dict}. */
    public static JsonNode toTree(ScanResult result) {
        return MAPPER.valueToTree(result);
    }

    public static ScanResult fromTree(JsonNode node) {
        try {
            return MAPPER.treeToValue(node, ScanResult.class);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalArgumentException("Not a scan result: " + e.getOriginalMessage(), e);
        }
    }

    /** The exact text the Python tool's {@code --json} option writes. */
    public static String json(List<ScanResult> results) {
        ArrayNode array = MAPPER.createArrayNode();
        results.forEach(r -> array.add(toTree(r)));
        return PyJson.dumps(array);
    }

    /** The exact text the Python tool's {@code --markdown} option writes. */
    public static String markdown(List<ScanResult> results) {
        List<String> lines = new ArrayList<>(List.of("# vetlnk report", ""));
        for (ScanResult result : results) {
            lines.add("## " + result.getInputUrl());
            lines.add("");
            lines.add("**Risk level:** " + result.getRiskLevel().value());
            lines.add("");
            if (!result.getRiskReasons().isEmpty()) {
                lines.add("**Why:**");
                result.getRiskReasons().forEach(reason -> lines.add("- " + reason));
                lines.add("");
            }
            if (!result.getHops().isEmpty()) {
                lines.add("**Redirect chain:**");
                lines.add("");
                lines.add("| # | URL | Status | IP / ASN | ms |");
                lines.add("|---|-----|--------|----------|----|");
                int i = 1;
                for (Hop hop : result.getHops()) {
                    String ipAsn = hop.ip() != null && !hop.ip().isEmpty() ? hop.ip() : "-";
                    if (hop.asn() != null && !hop.asn().isEmpty()) {
                        ipAsn += " (" + hop.asn() + ")";
                    }
                    lines.add("| " + i++ + " | " + hop.url() + " | " + status(hop) + " | " + ipAsn + " | "
                            + Py.fixed(hop.elapsedMs(), 0) + " |");
                }
                lines.add("");
            }
            DomainInfo di = result.getDomainInfo();
            if (di != null && (di.error() == null || di.error().isEmpty())) {
                lines.add("**Domain age:** " + Py.str(di.ageDays()) + " days (registered " + Py.str(di.registeredOn()) + ")");
                lines.add("");
            }
            FileInfo fi = result.getFileInfo();
            if (fi != null) {
                lines.add("**File:** " + orUnknown(fi.declaredFilename()) + " — true type: " + Py.str(fi.trueType())
                        + (fi.typeMismatch() ? " **(TYPE MISMATCH)**" : ""));
                lines.add("");
            }
            if (!result.getScanErrors().isEmpty()) {
                lines.add("**Notes:**");
                result.getScanErrors().forEach(err -> lines.add("- " + err));
                lines.add("");
            }
        }
        return String.join("\n", lines);
    }

    /**
     * Plain-text terminal report with the same sections as the Python tool's Rich output (the
     * Rich panel and table styling is not reproduced).
     */
    public static String text(ScanResult result) {
        StringBuilder out = new StringBuilder();
        out.append("vetlnk report — ").append(result.getInputUrl()).append('\n');
        out.append("Risk: ").append(result.getRiskLevel().value()).append("\n\n");
        if (!result.getRiskReasons().isEmpty()) {
            out.append("Why:\n");
            result.getRiskReasons().forEach(r -> out.append("  • ").append(r).append('\n'));
            out.append('\n');
        }
        if (!result.getHops().isEmpty()) {
            out.append("Redirect chain:\n");
            int i = 1;
            for (Hop hop : result.getHops()) {
                String tls = "-";
                if (hop.tls() != null) {
                    if (hop.tls().error() != null && !hop.tls().error().isEmpty()) {
                        tls = "err";
                    } else {
                        List<String> flags = new ArrayList<>();
                        if (hop.tls().selfSigned()) {
                            flags.add("self-signed");
                        }
                        if (hop.tls().sanMismatch()) {
                            flags.add("SAN mismatch");
                        }
                        tls = flags.isEmpty() ? "ok" : String.join(", ", flags);
                    }
                }
                String ipAsn = hop.ip() != null && !hop.ip().isEmpty() ? hop.ip() : "-";
                if (hop.asn() != null && !hop.asn().isEmpty()) {
                    ipAsn += " (" + hop.asn() + (hop.asnOrg() != null && !hop.asnOrg().isEmpty() ? " " + hop.asnOrg() : "") + ")";
                }
                out.append("  ").append(i++).append(". ").append(hop.url())
                        .append("  status=").append(status(hop))
                        .append("  ip=").append(ipAsn)
                        .append("  tls=").append(tls)
                        .append("  ms=").append(Py.fixed(hop.elapsedMs(), 0)).append('\n');
            }
        }
        DomainInfo di = result.getDomainInfo();
        if (di != null) {
            if (di.error() != null && !di.error().isEmpty()) {
                out.append("Domain age: unavailable (").append(di.error()).append(")\n");
            } else {
                out.append("Domain age: ").append(Py.str(di.ageDays())).append(" days (registered ")
                        .append(Py.str(di.registeredOn())).append(", registrar: ")
                        .append(di.registrar() == null || di.registrar().isEmpty() ? "unknown" : di.registrar()).append(")\n");
            }
        }
        if (!result.getDnsblResults().isEmpty()) {
            List<String> listed = new ArrayList<>();
            List<String> clean = new ArrayList<>();
            for (DnsblResult d : result.getDnsblResults()) {
                if (d.listed()) {
                    listed.add(d.listName());
                } else if (d.error() == null || d.error().isEmpty()) {
                    clean.add(d.listName());
                }
            }
            out.append("DNSBL: ")
                    .append(listed.isEmpty() ? "" : "listed on " + String.join(", ", listed) + " ")
                    .append(clean.isEmpty() ? "" : "clean on " + String.join(", ", clean)).append('\n');
        }
        FileInfo fi = result.getFileInfo();
        if (fi != null) {
            out.append("File: ").append(orUnknown(fi.declaredFilename())).append(" — true type: ").append(Py.str(fi.trueType()))
                    .append(fi.typeMismatch() ? " (TYPE MISMATCH)" : "").append('\n');
            if (fi.riskNote() != null && !fi.riskNote().isEmpty()) {
                out.append("  ").append(fi.riskNote()).append('\n');
            }
        }
        for (ProviderVerdict v : result.getProviderVerdicts()) {
            if (!v.available()) {
                out.append(v.provider()).append(": not configured — ").append(v.note() != null ? v.note() : "skipped").append('\n');
            } else if (v.error() != null && !v.error().isEmpty()) {
                out.append(v.provider()).append(": error — ").append(v.error()).append('\n');
            } else {
                out.append(v.provider()).append(": ").append(orZero(v.malicious())).append(" malicious / ")
                        .append(orZero(v.suspicious())).append(" suspicious / ").append(orZero(v.totalEngines()))
                        .append(" engines").append('\n');
            }
        }
        if (!result.getScanErrors().isEmpty()) {
            out.append('\n');
            result.getScanErrors().forEach(err -> out.append("note: ").append(err).append('\n'));
        }
        return out.toString();
    }

    private static String status(Hop hop) {
        if (hop.statusCode() != null && hop.statusCode() != 0) {
            return hop.statusCode().toString();
        }
        return hop.error() != null && !hop.error().isEmpty() ? hop.error() : "error";
    }

    private static String orUnknown(String s) {
        return s == null || s.isEmpty() ? "unknown" : s;
    }

    private static int orZero(Integer value) {
        return value == null ? 0 : value;
    }
}
