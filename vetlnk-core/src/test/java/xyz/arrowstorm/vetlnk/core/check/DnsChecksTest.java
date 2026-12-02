package xyz.arrowstorm.vetlnk.core.check;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import xyz.arrowstorm.vetlnk.core.model.DnsblResult;

/** DNSBL and ASN lookups against a scripted DNS client (no network). */
class DnsChecksTest {

    private static DnsClient scripted(Map<String, List<String>> answers) {
        return (name, type) -> {
            if (name.contains("timeout")) {
                throw new DnsClient.DnsException("The DNS operation timed out.", null);
            }
            List<String> values = answers.get(type + " " + name);
            if (values == null) {
                throw new DnsClient.NxDomainException(name);
            }
            return values;
        };
    }

    @Test
    void listedWhenZoneAnswers() {
        Dnsbl dnsbl = new Dnsbl(scripted(Map.of("A bad.example.dbl.spamhaus.org", List.of("127.0.1.4", "127.0.1.2"))));
        List<DnsblResult> results = dnsbl.checkDomain("bad.example");
        assertEquals(2, results.size());
        assertTrue(results.get(0).listed());
        assertEquals("dbl.spamhaus.org", results.get(0).listName());
        assertEquals("127.0.1.4, 127.0.1.2", results.get(0).detail());
        assertFalse(results.get(1).listed());
        assertNull(results.get(1).error());
    }

    @Test
    void noAnswerIsNotListed() {
        Dnsbl dnsbl = new Dnsbl(scripted(Map.of("A ok.example.multi.surbl.org", List.of())));
        DnsblResult result = dnsbl.queryZone("ok.example", "multi.surbl.org");
        assertFalse(result.listed());
        assertNull(result.error());
    }

    @Test
    void resolverFailureIsAnErrorNotAListing() {
        Dnsbl dnsbl = new Dnsbl(scripted(Map.of()));
        DnsblResult result = dnsbl.queryZone("timeout.example", "dbl.spamhaus.org");
        assertFalse(result.listed());
        assertEquals("The DNS operation timed out.", result.error());
    }

    @Test
    void asnLookupParsesTeamCymruAnswers() {
        AsnLookup lookup = new AsnLookup(scripted(Map.of(
                "TXT 8.8.8.8.origin.asn.cymru.com", List.of("\"15169 | 8.8.8.0/24 | US | arin | 2023-12-28\""),
                "TXT AS15169.asn.cymru.com", List.of("\"15169 | US | arin | 2000-03-30 | GOOGLE, US\""))));
        AsnLookup.Asn asn = lookup.lookup("8.8.8.8");
        assertEquals("AS15169", asn.asn());
        assertEquals("GOOGLE, US", asn.org());
    }

    @Test
    void asnLookupSkipsIpv6AndFailuresQuietly() {
        AsnLookup lookup = new AsnLookup(scripted(Map.of()));
        assertNull(lookup.lookup("2001:db8::1").asn());
        assertNull(lookup.lookup("192.0.2.1").asn());
    }

    @Test
    void txtJoiningMatchesDnspython() {
        assertEquals("abcdef", DnsClient.joinTxt("\"abc\" \"def\""));
        assertEquals("a \"quoted\" b", DnsClient.joinTxt("\"a \\\"quoted\\\" b\""));
        assertEquals("plain", DnsClient.joinTxt("plain"));
    }
}
