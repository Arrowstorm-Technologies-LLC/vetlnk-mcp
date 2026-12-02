package xyz.arrowstorm.vetlnk.core.scan;

import java.util.List;
import java.util.function.Function;
import xyz.arrowstorm.vetlnk.core.check.Heuristics;
import xyz.arrowstorm.vetlnk.core.model.DnsblResult;
import xyz.arrowstorm.vetlnk.core.model.DomainInfo;
import xyz.arrowstorm.vetlnk.core.model.FileInfo;
import xyz.arrowstorm.vetlnk.core.model.Hop;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;
import xyz.arrowstorm.vetlnk.core.util.IpLiteral;
import xyz.arrowstorm.vetlnk.core.util.UrlParts;

/**
 * The default, safe, read-only scan pass for one URL (a port of {@code scanner.scan_url}). Each
 * stage is injected so tests can replace the network-facing ones; a failure in one stage is
 * recorded as a scan note and never aborts the scan.
 */
public final class Scanner {

    /** A URL after scheme normalization, plus the note explaining any change. */
    public record Normalized(String url, String note) {
    }

    private final Function<String, List<Hop>> redirects;
    private final Function<String, DomainInfo> domainAge;
    private final Function<String, List<DnsblResult>> dnsbl;
    private final Function<String, FileInfo> fileProbe;

    public Scanner(Function<String, List<Hop>> redirects, Function<String, DomainInfo> domainAge,
            Function<String, List<DnsblResult>> dnsbl, Function<String, FileInfo> fileProbe) {
        this.redirects = redirects;
        this.domainAge = domainAge;
        this.dnsbl = dnsbl;
        this.fileProbe = fileProbe;
    }

    /**
     * Defaults a fully scheme-less input to https://, as browsers do. An explicit non-http scheme
     * such as {@code ftp://} is left alone rather than mangled.
     */
    public static Normalized normalize(String url) {
        if (!url.contains("://")) {
            return new Normalized("https://" + url, "no scheme in '" + url + "' — assuming https://");
        }
        return new Normalized(url, null);
    }

    public ScanResult scan(String inputUrl) {
        ScanResult result = new ScanResult(inputUrl);
        Normalized normalized = normalize(inputUrl);
        String url = normalized.url();
        if (normalized.note() != null) {
            result.getScanErrors().add(normalized.note());
        }

        List<Hop> hops;
        try {
            hops = redirects.apply(url);
        } catch (RuntimeException e) {
            result.getScanErrors().add("redirect tracking failed: " + message(e));
            hops = List.of();
        }
        result.setHops(hops);

        Hop last = hops.isEmpty() ? null : hops.get(hops.size() - 1);
        boolean lastFailed = last != null && last.error() != null && !last.error().isEmpty();
        result.setFinalUrl(last != null ? last.url() : url);
        if (lastFailed) {
            result.getScanErrors().add(last.error());
        }

        String finalHost = hostOf(result.getFinalUrl());
        boolean ipLiteral = !finalHost.isEmpty() && IpLiteral.isIp(finalHost);

        if (ipLiteral) {
            result.getScanErrors().add(
                    "Host is a raw IP address — domain-based WHOIS age and DNSBL (Spamhaus DBL/SURBL) "
                            + "checks don't apply and were skipped; see the 'IP-literal URL' heuristic instead.");
        } else if (!finalHost.isEmpty()) {
            try {
                result.setDomainInfo(domainAge.apply(finalHost));
            } catch (RuntimeException e) {
                result.getScanErrors().add("WHOIS lookup failed: " + message(e));
            }
            try {
                result.setDnsblResults(dnsbl.apply(finalHost));
            } catch (RuntimeException e) {
                result.getScanErrors().add("DNSBL lookup failed: " + message(e));
            }
        }

        try {
            result.setHeuristics(Heuristics.run(result.getFinalUrl(), hops));
        } catch (RuntimeException e) {
            result.getScanErrors().add("heuristics failed: " + message(e));
        }

        if (last != null && last.statusCode() != null && last.statusCode() != 0 && last.statusCode() < 400) {
            try {
                result.setFileInfo(fileProbe.apply(result.getFinalUrl()));
            } catch (RuntimeException e) {
                result.getScanErrors().add("file probe failed: " + message(e));
            }
        }
        return result;
    }

    private static String hostOf(String url) {
        try {
            return UrlParts.split(url).hostnameOrEmpty();
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    private static String message(Throwable e) {
        return e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
    }
}
