package xyz.arrowstorm.vetlnk.core.check;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import xyz.arrowstorm.vetlnk.core.model.Hop;
import xyz.arrowstorm.vetlnk.core.model.TlsInfo;
import xyz.arrowstorm.vetlnk.core.util.HttpSupport;
import xyz.arrowstorm.vetlnk.core.util.IpLiteral;
import xyz.arrowstorm.vetlnk.core.util.RedirectUrls;
import xyz.arrowstorm.vetlnk.core.util.UrlParts;

/**
 * Walks a redirect chain by hand (the client never auto-follows), recording status, headers,
 * timing, TLS and IP/ASN for every hop. Response bodies are never read: each hop's body stream is
 * cancelled as soon as the headers arrive.
 */
public final class RedirectTracker {

    public static final int MAX_HOPS = 15;
    public static final Set<Integer> REDIRECT_STATUS_CODES = Set.of(301, 302, 303, 307, 308);

    private final HttpClient client;
    private final Duration timeout;
    private final Function<String, String> ipResolver;
    private final Function<String, TlsInfo> tlsInspector;
    private final Function<String, AsnLookup.Asn> asnLookup;

    /**
     * @param client a client with redirects disabled
     * @param ipResolver host to IPv4 string (or the host itself when it is an IP literal), or null
     * @param tlsInspector host to TLS summary for https hops (port 443, as upstream)
     * @param asnLookup IP to ASN
     */
    public RedirectTracker(HttpClient client, Duration timeout, Function<String, String> ipResolver,
            Function<String, TlsInfo> tlsInspector, Function<String, AsnLookup.Asn> asnLookup) {
        this.client = client;
        this.timeout = timeout;
        this.ipResolver = ipResolver;
        this.tlsInspector = tlsInspector;
        this.asnLookup = asnLookup;
    }

    /** Default wiring: system DNS, real TLS inspection and Team Cymru ASN lookups. */
    public static RedirectTracker withDefaults(HttpClient client, Duration timeout, DnsClient dns) {
        TlsInspector tls = new TlsInspector(timeout, java.time.Clock.systemUTC());
        AsnLookup asn = new AsnLookup(dns);
        return new RedirectTracker(client, timeout, RedirectTracker::resolveIp, host -> tls.inspect(host, 443), asn::lookup);
    }

    /** Python {@code socket.gethostbyname}: the first IPv4 address, or null. */
    public static String resolveIp(String hostname) {
        if (IpLiteral.isIp(hostname)) {
            return hostname;
        }
        try {
            for (InetAddress address : InetAddress.getAllByName(hostname)) {
                if (address instanceof Inet4Address) {
                    return address.getHostAddress();
                }
            }
            return null;
        } catch (UnknownHostException | SecurityException e) {
            return null;
        }
    }

    public List<Hop> follow(String url) {
        List<Hop> hops = new ArrayList<>();
        String current = url;
        Set<String> seen = new HashSet<>();

        for (int i = 0; i < MAX_HOPS; i++) {
            if (!seen.add(current)) {
                hops.add(Hop.failed(current, 0, null, "redirect loop detected"));
                break;
            }
            UrlParts parts = UrlParts.split(current);
            String hostname = parts.hostname();
            String ip = hostname != null ? ipResolver.apply(hostname) : null;

            long start = System.nanoTime();
            HttpSupport.CappedResponse response;
            try {
                HttpRequest request = HttpRequest.newBuilder(HttpSupport.toUri(current))
                        .timeout(timeout)
                        .header("User-Agent", HttpSupport.USER_AGENT)
                        .GET()
                        .build();
                // Body cap of zero: hop tracking needs only the status line and headers. Reading
                // the body here would download the target file on every scan.
                response = HttpSupport.sendCapped(client, request, 0, timeout);
            } catch (IOException | IllegalArgumentException e) {
                hops.add(Hop.failed(current, elapsedMs(start), ip,
                        e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage()));
                break;
            }
            double elapsed = elapsedMs(start);
            Map<String, String> headers = HttpSupport.flattenHeaders(response.headers());

            String location = headers.get("location");
            String next = null;
            if (REDIRECT_STATUS_CODES.contains(response.statusCode()) && location != null) {
                try {
                    next = RedirectUrls.next(current, location);
                } catch (IllegalArgumentException e) {
                    // httpx fails the whole request on an unusable Location; record it the same way.
                    hops.add(Hop.failed(current, elapsed, ip, "Invalid URL in location header: " + location));
                    break;
                }
            }

            TlsInfo tls = "https".equals(parts.scheme()) && hostname != null ? tlsInspector.apply(hostname) : null;
            AsnLookup.Asn asn = ip != null ? asnLookup.apply(ip) : AsnLookup.Asn.NONE;

            hops.add(new Hop(current, response.statusCode(), headers, elapsed, ip, asn.asn(), asn.org(), tls, null));

            if (next == null) {
                break;
            }
            current = next;
        }
        return hops;
    }

    private static double elapsedMs(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000.0;
    }
}
