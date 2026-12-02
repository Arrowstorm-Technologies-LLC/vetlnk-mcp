package xyz.arrowstorm.vetlnk.core.check;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import xyz.arrowstorm.vetlnk.core.model.HeuristicFinding;
import xyz.arrowstorm.vetlnk.core.model.Hop;

/** Port of the Python tool's tests/test_heuristics.py. */
class HeuristicsTest {

    private static Hop hop(String url) {
        return new Hop(url, 200, java.util.Map.of(), 10, null, null, null, null, null);
    }

    private static boolean triggered(List<HeuristicFinding> findings, String name) {
        return findings.stream().filter(f -> f.name().equals(name)).findFirst().orElseThrow().triggered();
    }

    private static List<HeuristicFinding> run(String url) {
        return Heuristics.run(url, List.of(hop(url)));
    }

    @Test
    void ipLiteralUrlFlagged() {
        assertTrue(triggered(run("http://8.8.8.8/path"), "ip_literal_url"));
    }

    @Test
    void normalDomainNotFlaggedAsIp() {
        assertFalse(triggered(run("https://example.com/"), "ip_literal_url"));
    }

    @Test
    void punycodeDomainFlagged() {
        assertTrue(triggered(run("https://xn--pypal-4ve.com/login"), "punycode_domain"));
    }

    @Test
    void brandLookalikeFlagged() {
        assertTrue(triggered(run("https://paypa1-secure.tk/"), "brand_lookalike"));
    }

    @Test
    void brandOwnDomainNotFlagged() {
        assertFalse(triggered(run("https://paypal.com/"), "brand_lookalike"));
    }

    @Test
    void suspiciousTldFlagged() {
        assertTrue(triggered(run("https://freebies.zip/"), "suspicious_tld"));
    }

    @Test
    void excessiveRedirectDepthFlagged() {
        List<Hop> hops = IntStream.range(0, 6).mapToObj(i -> hop("https://example.com/" + i)).toList();
        assertTrue(triggered(Heuristics.run(hops.get(5).url(), hops), "excessive_redirect_depth"));
    }

    @Test
    void shallowRedirectDepthNotFlagged() {
        List<Hop> hops = List.of(hop("https://example.com/a"), hop("https://example.com/b"));
        assertFalse(triggered(Heuristics.run(hops.get(1).url(), hops), "excessive_redirect_depth"));
    }

    @Test
    void suspiciousQueryParamsFlagged() {
        assertTrue(triggered(run("https://example.com/reset?token=abc123&next=/account"), "suspicious_query_params"));
    }

    @Test
    void userinfoObfuscationFlagged() {
        assertTrue(triggered(run("https://real-bank.com@evil.example/phish"), "userinfo_obfuscation"));
    }

    @Test
    void highEntropyPathFlagged() {
        assertTrue(triggered(run("https://example.com/a8x2kZ9pQmR7vT3nL5cW1eY6uI0oP4sD8fG2hJ6kM9nB3vC7x"),
                "high_url_entropy"));
    }

    @Test
    void cleanUrlTriggersNothing() {
        assertTrue(run("https://example.com/about").stream().noneMatch(HeuristicFinding::triggered));
    }

    // Java-port specific: a host java.net.URI cannot parse must still be seen by the heuristics.

    @Test
    void underscoreHostStillAnalyzed() {
        assertTrue(triggered(run("https://paypa1_login.tk/x"), "suspicious_tld"));
    }
}
