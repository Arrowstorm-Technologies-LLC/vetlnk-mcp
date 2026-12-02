package xyz.arrowstorm.vetlnk.core.check;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import xyz.arrowstorm.vetlnk.core.model.DnsblResult;

/** Zero-signup domain blocklist queries (Spamhaus DBL, SURBL): plain DNS, no API key. */
public final class Dnsbl {

    /** Label to zone. Any A answer for {@code <domain>.<zone>} means "listed". */
    public static final Map<String, String> ZONES;

    static {
        Map<String, String> zones = new LinkedHashMap<>();
        zones.put("Spamhaus DBL", "dbl.spamhaus.org");
        zones.put("SURBL", "multi.surbl.org");
        ZONES = java.util.Collections.unmodifiableMap(zones);
    }

    private final DnsClient dns;

    public Dnsbl(DnsClient dns) {
        this.dns = dns;
    }

    public DnsblResult queryZone(String domain, String zone) {
        String query = domain + "." + zone;
        try {
            List<String> codes = dns.lookup(query, "A");
            if (codes.isEmpty()) {
                return DnsblResult.notListed(zone);
            }
            return new DnsblResult(zone, true, String.join(", ", codes), null);
        } catch (DnsClient.NxDomainException e) {
            return DnsblResult.notListed(zone);
        } catch (DnsClient.DnsException e) {
            return new DnsblResult(zone, false, null, e.getMessage());
        }
    }

    /** Queries every zone; errors are per zone and never fatal. */
    public List<DnsblResult> checkDomain(String domain) {
        List<DnsblResult> results = new ArrayList<>();
        for (String zone : ZONES.values()) {
            results.add(queryZone(domain, zone));
        }
        return results;
    }
}
