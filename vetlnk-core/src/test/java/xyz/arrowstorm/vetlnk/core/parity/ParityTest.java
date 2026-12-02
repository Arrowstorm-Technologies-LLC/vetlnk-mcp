package xyz.arrowstorm.vetlnk.core.parity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;
import static xyz.arrowstorm.vetlnk.core.parity.Fixtures.rows;
import static xyz.arrowstorm.vetlnk.core.parity.Fixtures.text;

import com.fasterxml.jackson.databind.JsonNode;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import xyz.arrowstorm.vetlnk.core.TestHttpServer;
import xyz.arrowstorm.vetlnk.core.check.FileTypeProbe;
import xyz.arrowstorm.vetlnk.core.check.Heuristics;
import xyz.arrowstorm.vetlnk.core.check.RiskSynthesizer;
import xyz.arrowstorm.vetlnk.core.model.FileInfo;
import xyz.arrowstorm.vetlnk.core.model.HeuristicFinding;
import xyz.arrowstorm.vetlnk.core.model.Hop;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;
import xyz.arrowstorm.vetlnk.core.report.Reports;
import xyz.arrowstorm.vetlnk.core.scan.Scanner;
import xyz.arrowstorm.vetlnk.core.util.HttpSupport;
import xyz.arrowstorm.vetlnk.core.util.IpLiteral;
import xyz.arrowstorm.vetlnk.core.util.Py;
import xyz.arrowstorm.vetlnk.core.util.RedirectUrls;
import xyz.arrowstorm.vetlnk.core.util.UrlParts;

/**
 * Replays the inputs recorded from the original Python vetlnk (v0.5.0) through the Java port and
 * requires the same outputs. See {@code parity/generate_fixtures.py}.
 */
class ParityTest {

    private static TestHttpServer server;

    @BeforeAll
    static void startServer() {
        server = new TestHttpServer();
        for (JsonNode row : rows("probe")) {
            String path = row.get("path").asText();
            String contextPath = path.contains("?") ? path.substring(0, path.indexOf('?')) : path;
            String decodedPath = Py.unquote(contextPath);
            server.route(decodedPath, exchange -> {
                if ("HEAD".equals(exchange.getRequestMethod())) {
                    TestHttpServer.respond(exchange, 200, stringMap(row.get("head_headers")), new byte[0]);
                } else {
                    TestHttpServer.respond(exchange, row.get("get_status").asInt(), stringMap(row.get("get_headers")),
                            HexFormat.of().parseHex(row.get("body_hex").asText()));
                }
            });
        }
    }

    @AfterAll
    static void stopServer() {
        server.close();
    }

    @TestFactory
    Stream<DynamicTest> urlsplit() {
        return rows("urlsplit").stream().map(row -> dynamicTest("urlsplit " + row.get("url"), () -> {
            String url = row.get("url").asText();
            if (row.get("error").asBoolean()) {
                assertThrows(IllegalArgumentException.class, () -> UrlParts.split(url));
                return;
            }
            UrlParts parts = UrlParts.split(url);
            assertEquals(row.get("scheme").asText(), parts.scheme(), "scheme");
            assertEquals(row.get("netloc").asText(), parts.netloc(), "netloc");
            assertEquals(row.get("path").asText(), parts.path(), "path");
            assertEquals(row.get("query").asText(), parts.query(), "query");
            assertEquals(row.get("fragment").asText(), parts.fragment(), "fragment");
            assertEquals(text(row.get("hostname")), parts.hostname(), "hostname");
        }));
    }

    @TestFactory
    Stream<DynamicTest> ipLiteral() {
        return rows("ip_literal").stream().map(row -> dynamicTest("ip " + row.get("text"),
                () -> assertEquals(row.get("is_ip").asBoolean(), IpLiteral.isIp(row.get("text").asText()))));
    }

    @TestFactory
    Stream<DynamicTest> heuristics() {
        return rows("heuristics").stream().map(row -> dynamicTest("heuristics " + row.get("final_url"), () -> {
            String finalUrl = row.get("final_url").asText();
            List<Hop> hops = new ArrayList<>();
            row.get("hop_urls").forEach(u -> hops.add(Hop.of(u.asText(), 200)));
            if (row.get("error").asBoolean()) {
                assertThrows(IllegalArgumentException.class, () -> Heuristics.run(finalUrl, hops));
                return;
            }
            List<HeuristicFinding> actual = Heuristics.run(finalUrl, hops);
            JsonNode expected = row.get("findings");
            assertEquals(expected.size(), actual.size());
            for (int i = 0; i < actual.size(); i++) {
                JsonNode e = expected.get(i);
                HeuristicFinding a = actual.get(i);
                assertEquals(e.get("name").asText(), a.name());
                assertEquals(e.get("triggered").asBoolean(), a.triggered(), a.name());
                assertEquals(e.get("detail").asText(), a.detail(), a.name());
                assertEquals(e.get("severity").asText(), a.severity(), a.name());
            }
        }));
    }

    @TestFactory
    Stream<DynamicTest> entropy() {
        return rows("entropy").stream().map(row -> dynamicTest("entropy " + row.get("text"), () -> assertEquals(
                row.get("entropy").asDouble(), Heuristics.shannonEntropy(row.get("text").asText()), 1e-12)));
    }

    @TestFactory
    Stream<DynamicTest> formatFixed() {
        return rows("format_fixed").stream().map(row -> dynamicTest("format " + row.get("value"), () -> {
            double value = row.get("value").asDouble();
            assertEquals(row.get("f2").asText(), Py.fixed(value, 2));
            assertEquals(row.get("f0").asText(), Py.fixed(value, 0));
        }));
    }

    @TestFactory
    Stream<DynamicTest> parseQsl() {
        return rows("parse_qsl").stream().map(row -> dynamicTest("parse_qsl " + row.get("query"), () -> {
            List<List<String>> expected = new ArrayList<>();
            row.get("pairs").forEach(p -> expected.add(List.of(p.get(0).asText(), p.get(1).asText())));
            List<List<String>> actual = Py.parseQsl(row.get("query").asText()).stream()
                    .map(e -> List.of(e.getKey(), e.getValue())).toList();
            assertEquals(expected, actual);
        }));
    }

    @TestFactory
    Stream<DynamicTest> unquote() {
        return rows("unquote").stream().map(row -> dynamicTest("unquote " + row.get("text"),
                () -> assertEquals(row.get("result").asText(), Py.unquote(row.get("text").asText()))));
    }

    @TestFactory
    Stream<DynamicTest> normalize() {
        return rows("normalize").stream().map(row -> dynamicTest("normalize " + row.get("url"), () -> {
            Scanner.Normalized n = Scanner.normalize(row.get("url").asText());
            assertEquals(row.get("normalized").asText(), n.url());
            assertEquals(text(row.get("note")), n.note());
        }));
    }

    @TestFactory
    Stream<DynamicTest> signatures() {
        return rows("signatures").stream().map(row -> dynamicTest("signature " + row.get("hex"), () -> {
            FileTypeProbe.Signature match = FileTypeProbe.matchSignature(HexFormat.of().parseHex(row.get("hex").asText()));
            assertEquals(text(row.get("label")), match == null ? null : match.label());
            assertEquals(text(row.get("note")), match == null ? null : match.note());
        }));
    }

    @TestFactory
    Stream<DynamicTest> declaredFilename() {
        return rows("declared_filename").stream().map(row -> dynamicTest("filename " + row.get("url"), () ->
                assertEquals(text(row.get("filename")),
                        FileTypeProbe.declaredFilename(row.get("url").asText(), text(row.get("content_disposition"))))));
    }

    @TestFactory
    Stream<DynamicTest> fileProbe() {
        FileTypeProbe probe = new FileTypeProbe(HttpSupport.newClient(true, Duration.ofSeconds(5)), Duration.ofSeconds(5));
        return rows("probe").stream().map(row -> dynamicTest("probe " + row.get("name").asText(), () -> {
            FileInfo actual = probe.probe(server.url(row.get("path").asText()));
            JsonNode expected = row.get("result");
            if (expected.isNull()) {
                assertNull(actual);
                return;
            }
            assertNotNull(actual);
            assertEquals(text(expected.get("declared_filename")), actual.declaredFilename(), "declared_filename");
            assertEquals(text(expected.get("declared_content_type")), actual.declaredContentType(), "content type");
            assertEquals(expected.get("content_length").isNull() ? null : expected.get("content_length").asLong(),
                    actual.contentLength(), "content_length");
            assertEquals(text(expected.get("true_type")), actual.trueType(), "true_type");
            assertEquals(text(expected.get("true_type_source")), actual.trueTypeSource());
            assertEquals(expected.get("type_mismatch").asBoolean(), actual.typeMismatch(), "type_mismatch");
            assertEquals(text(expected.get("risk_note")), actual.riskNote(), "risk_note");
            assertEquals(text(expected.get("hosting_domain")), actual.hostingDomain(), "hosting_domain");
        }));
    }

    @TestFactory
    Stream<DynamicTest> redirects() {
        return rows("redirects").stream().map(row -> dynamicTest(
                "redirect " + row.get("base").asText() + " + " + row.get("location").asText(),
                () -> assertEquals(row.get("next").asText(),
                        RedirectUrls.next(row.get("base").asText(), row.get("location").asText()))));
    }

    @TestFactory
    Stream<DynamicTest> risk() {
        List<JsonNode> cases = rows("risk");
        return java.util.stream.IntStream.range(0, cases.size()).mapToObj(i -> dynamicTest("risk case " + i, () -> {
            JsonNode row = cases.get(i);
            ScanResult result = Reports.fromTree(row.get("input"));
            RiskSynthesizer.synthesize(result);
            assertEquals(row.get("risk_level").asText(), result.getRiskLevel().value());
            List<String> reasons = new ArrayList<>();
            row.get("risk_reasons").forEach(r -> reasons.add(r.asText()));
            assertEquals(reasons, result.getRiskReasons());
        }));
    }

    @TestFactory
    Stream<DynamicTest> reports() {
        List<JsonNode> cases = rows("report");
        return java.util.stream.IntStream.range(0, cases.size()).mapToObj(i -> dynamicTest("report case " + i, () -> {
            JsonNode row = cases.get(i);
            List<ScanResult> results = new ArrayList<>();
            row.get("input").forEach(r -> results.add(Reports.fromTree(r)));
            assertEquals(row.get("json").asText(), Reports.json(results), "JSON report bytes");
            assertEquals(row.get("markdown").asText(), Reports.markdown(results), "Markdown report bytes");
        }));
    }

    private static Map<String, String> stringMap(JsonNode node) {
        Map<String, String> map = new LinkedHashMap<>();
        node.properties().forEach(e -> map.put(e.getKey(), e.getValue().asText()));
        return map;
    }
}
