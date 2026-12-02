package xyz.arrowstorm.vetlnk.core.check;

import java.util.List;
import xyz.arrowstorm.vetlnk.core.util.IpLiteral;

/** Zero-signup ASN lookup through Team Cymru's DNS-based whois service. IPv4 only, as upstream. */
public final class AsnLookup {

    /** An autonomous system number (e.g. {@code AS15169}) and its organization name. */
    public record Asn(String asn, String org) {
        static final Asn NONE = new Asn(null, null);
    }

    private final DnsClient dns;

    public AsnLookup(DnsClient dns) {
        this.dns = dns;
    }

    public Asn lookup(String ip) {
        if (ip == null || !IpLiteral.isIpv4(ip)) {
            // Team Cymru's IPv6 origin lookup uses a nibble format the original tool skips too.
            return Asn.NONE;
        }
        try {
            String[] octets = ip.split("\\.");
            String reversed = octets[3] + "." + octets[2] + "." + octets[1] + "." + octets[0];
            List<String> origin = dns.lookup(reversed + ".origin.asn.cymru.com", "TXT");
            // Format: "ASN | prefix | country | registry | allocated"
            String txt = DnsClient.joinTxt(origin.get(0));
            String asn = txt.split("\\|", -1)[0].strip();
            if (!asn.isEmpty() && !asn.startsWith("AS")) {
                asn = "AS" + asn;
            }
            List<String> orgAnswer = dns.lookup(asn + ".asn.cymru.com", "TXT");
            // Format: "ASN | country | registry | allocated | AS Name"
            String[] parts = DnsClient.joinTxt(orgAnswer.get(0)).split("\\|", -1);
            String org = parts[parts.length - 1].strip();
            return new Asn(asn, org);
        } catch (DnsClient.NxDomainException | DnsClient.DnsException | IndexOutOfBoundsException e) {
            return Asn.NONE;
        }
    }
}
