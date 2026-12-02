package xyz.arrowstorm.vetlnk.core.check;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import xyz.arrowstorm.vetlnk.core.model.HeuristicFinding;
import xyz.arrowstorm.vetlnk.core.model.Hop;
import xyz.arrowstorm.vetlnk.core.util.IpLiteral;
import xyz.arrowstorm.vetlnk.core.util.Py;
import xyz.arrowstorm.vetlnk.core.util.UrlParts;

/** Local, zero-network heuristics run against the redirect chain and final URL. */
public final class Heuristics {

    /** Commonly spoofed brands for look-alike checks. A fast local signal, not a brand database. */
    public static final List<String> COMMONLY_SPOOFED_BRANDS = List.of(
            "google", "microsoft", "apple", "amazon", "paypal", "netflix", "facebook",
            "instagram", "bankofamerica", "wellsfargo", "chase", "citibank", "coinbase",
            "binance", "steam", "discord", "twitter", "linkedin", "adobe", "dropbox",
            "github", "outlook", "office365", "docusign", "irs", "usps", "fedex", "dhl");

    public static final Set<String> SUSPICIOUS_TLDS = Set.of(
            "zip", "mov", "top", "xyz", "gq", "cf", "tk", "ml", "ga", "work", "click",
            "link", "loan", "download", "review", "country", "kim", "science", "party");

    public static final Set<String> SUSPICIOUS_QUERY_PARAM_KEYS = Set.of(
            "token", "auth", "session", "verify", "redirect", "url", "return", "next",
            "continue", "login", "password", "otp");

    public static final int MAX_REASONABLE_REDIRECT_DEPTH = 4;

    private static final Pattern AT_SIGN = Pattern.compile("://[^/]*@", Pattern.DOTALL);

    private Heuristics() {
    }

    /** Runs every heuristic, in the same order as the Python tool. */
    public static List<HeuristicFinding> run(String finalUrl, List<Hop> hops) {
        String host = UrlParts.split(finalUrl).hostnameOrEmpty();
        List<HeuristicFinding> findings = new ArrayList<>();
        findings.add(checkPunycode(host));
        findings.add(checkBrandLookalike(host));
        findings.add(checkSuspiciousTld(host));
        findings.add(checkIpLiteral(host));
        findings.add(checkRedirectDepth(hops));
        findings.add(checkUrlEntropy(finalUrl));
        findings.add(checkQueryParams(finalUrl));
        findings.add(checkUserinfoObfuscation(finalUrl));
        return findings;
    }

    /** Shannon entropy in bits per character (code point), summed like Python's {@code sum()}. */
    public static double shannonEntropy(String s) {
        if (s.isEmpty()) {
            return 0.0;
        }
        Map<Integer, Integer> counts = new LinkedHashMap<>();
        s.codePoints().forEach(cp -> counts.merge(cp, 1, Integer::sum));
        int length = Py.len(s);
        double[] terms = new double[counts.size()];
        int i = 0;
        for (int count : counts.values()) {
            double p = (double) count / length;
            terms[i++] = p * log2(p);
        }
        return -Py.fsum(terms);
    }

    private static double log2(double x) {
        return Math.log(x) / Math.log(2.0);
    }

    static HeuristicFinding checkPunycode(String host) {
        if (host.startsWith("xn--") || host.contains(".xn--")) {
            return HeuristicFinding.hit("punycode_domain",
                    "Host contains punycode-encoded label (" + host + ") — often used to spoof "
                            + "look-alike brand domains with non-ASCII characters.",
                    "high");
        }
        return HeuristicFinding.clear("punycode_domain");
    }

    /** Levenshtein distance over code points. */
    public static int levenshtein(String a, String b) {
        if (a.equals(b)) {
            return 0;
        }
        int[] ca = a.codePoints().toArray();
        int[] cb = b.codePoints().toArray();
        int[] prev = new int[cb.length + 1];
        for (int j = 0; j <= cb.length; j++) {
            prev[j] = j;
        }
        for (int i = 1; i <= ca.length; i++) {
            int[] curr = new int[cb.length + 1];
            curr[0] = i;
            for (int j = 1; j <= cb.length; j++) {
                curr[j] = Math.min(Math.min(prev[j] + 1, curr[j - 1] + 1),
                        prev[j - 1] + (ca[i - 1] != cb[j - 1] ? 1 : 0));
            }
            prev = curr;
        }
        return prev[cb.length];
    }

    static HeuristicFinding checkBrandLookalike(String host) {
        String[] labels = Py.lower(host).split("\\.", -1);
        String registrableRaw = labels.length >= 2 ? labels[labels.length - 2] : labels[0];
        String registrable = registrableRaw.replace("-", "");
        List<String> tokens = new ArrayList<>(List.of(registrableRaw.split("-", -1)));
        tokens.add(registrable);

        for (String brand : COMMONLY_SPOOFED_BRANDS) {
            if (brand.equals(registrable)) {
                continue;
            }
            if (registrable.contains(brand) && Py.len(registrable) <= Py.len(brand) + 4) {
                return HeuristicFinding.hit("brand_lookalike",
                        "Domain '" + host + "' embeds brand name '" + brand + "' but isn't the brand's "
                                + "own domain — a common phishing pattern.",
                        "medium");
            }
            for (String token : tokens) {
                if (token.equals(brand) || token.isEmpty()) {
                    continue;
                }
                // Distance 1 only: catches "paypa1", "gooogle", "microsft" without firing on
                // unrelated short words that merely resemble a brand.
                if (Math.abs(Py.len(token) - Py.len(brand)) <= 1 && levenshtein(token, brand) == 1) {
                    return HeuristicFinding.hit("brand_lookalike",
                            "Domain '" + host + "' looks like a one-character typosquat of '" + brand
                                    + "' — a common phishing pattern.",
                            "medium");
                }
            }
        }
        return HeuristicFinding.clear("brand_lookalike");
    }

    static HeuristicFinding checkSuspiciousTld(String host) {
        String tld = host.contains(".") ? Py.lower(host.substring(host.lastIndexOf('.') + 1)) : "";
        if (SUSPICIOUS_TLDS.contains(tld)) {
            return HeuristicFinding.hit("suspicious_tld",
                    "TLD '." + tld + "' is disproportionately used for abuse/phishing campaigns.", "low");
        }
        return HeuristicFinding.clear("suspicious_tld");
    }

    static HeuristicFinding checkIpLiteral(String host) {
        if (!IpLiteral.isIp(host)) {
            return HeuristicFinding.clear("ip_literal_url");
        }
        return HeuristicFinding.hit("ip_literal_url",
                "URL uses a raw IP address (" + host + ") instead of a domain name — legitimate "
                        + "sites rarely link directly to IPs.",
                "medium");
    }

    static HeuristicFinding checkRedirectDepth(List<Hop> hops) {
        int depth = hops.size() - 1;
        if (depth > MAX_REASONABLE_REDIRECT_DEPTH) {
            return HeuristicFinding.hit("excessive_redirect_depth",
                    depth + " redirect hops before landing — chains this long are often used "
                            + "to evade link scanners or obscure the final destination.",
                    "medium");
        }
        return HeuristicFinding.clear("excessive_redirect_depth");
    }

    static HeuristicFinding checkUrlEntropy(String url) {
        UrlParts parts = UrlParts.split(url);
        String pathAndQuery = parts.path() + parts.query();
        double entropy = shannonEntropy(pathAndQuery);
        if (entropy > 4.2 && Py.len(pathAndQuery) > 20) {
            return HeuristicFinding.hit("high_url_entropy",
                    "Path/query has high entropy (" + Py.fixed(entropy, 2) + " bits/char) — consistent with "
                            + "randomly-generated tracking or payload-hiding paths.",
                    "low");
        }
        return HeuristicFinding.clear("high_url_entropy");
    }

    static HeuristicFinding checkQueryParams(String url) {
        // dict(parse_qsl(...)): first occurrence fixes a key's position, later ones only overwrite.
        Set<String> keys = new LinkedHashSet<>();
        for (Map.Entry<String, String> pair : Py.parseQsl(UrlParts.split(url).query())) {
            keys.add(pair.getKey());
        }
        List<String> hits = keys.stream().filter(k -> SUSPICIOUS_QUERY_PARAM_KEYS.contains(Py.lower(k))).toList();
        if (!hits.isEmpty()) {
            return HeuristicFinding.hit("suspicious_query_params",
                    "Query string carries sensitive-sounding parameter(s): " + String.join(", ", hits) + ".",
                    "low");
        }
        return HeuristicFinding.clear("suspicious_query_params");
    }

    static HeuristicFinding checkUserinfoObfuscation(String url) {
        if (AT_SIGN.matcher(url).find()) {
            return HeuristicFinding.hit("userinfo_obfuscation",
                    "URL embeds an '@' before the host — everything before it is ignored by "
                            + "browsers and commonly used to disguise the real destination.",
                    "high");
        }
        return HeuristicFinding.clear("userinfo_obfuscation");
    }
}
