package xyz.arrowstorm.vetlnk.core.check;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import xyz.arrowstorm.vetlnk.core.model.DomainInfo;
import xyz.arrowstorm.vetlnk.core.util.HttpSupport;

/**
 * Domain registration age from RDAP (via the rdap.org bootstrap redirector). Freshly registered
 * domains are a risk signal. The Python tool tries port-43 WHOIS first and falls back to this
 * same RDAP query; the Java port implements only the RDAP path.
 */
public final class RdapDomainAge {

    public static final String DEFAULT_BOOTSTRAP = "https://rdap.org/domain/";
    public static final String FAILURE = "RDAP lookup failed or returned no data";
    private static final int MAX_BODY = 2 * 1024 * 1024;

    private final HttpClient client;
    private final String bootstrap;
    private final Duration timeout;
    private final Clock clock;
    private final ObjectMapper mapper = new ObjectMapper();

    public RdapDomainAge(HttpClient client, String bootstrap, Duration timeout, Clock clock) {
        this.client = client;
        this.bootstrap = bootstrap;
        this.timeout = timeout;
        this.clock = clock;
    }

    public RdapDomainAge() {
        this(HttpSupport.newClient(true, Duration.ofSeconds(8)), DEFAULT_BOOTSTRAP, Duration.ofSeconds(8),
                Clock.systemUTC());
    }

    /**
     * Looks up {@code domain}. RDAP only knows registered domains, so when a host such as
     * {@code www.python.org} has no record, parent names are tried ({@code python.org}), stopping
     * at two labels. The Python tool gets the same effect from its WHOIS library; the result is
     * still reported under the host that was asked for.
     */
    public DomainInfo lookup(String domain) {
        String candidate = domain;
        while (true) {
            DomainInfo info = viaRdap(domain, candidate);
            if (info != null) {
                return info;
            }
            int dot = candidate.indexOf('.');
            if (dot < 0 || candidate.indexOf('.', dot + 1) < 0) {
                return DomainInfo.failed(domain, FAILURE);
            }
            candidate = candidate.substring(dot + 1);
        }
    }

    private DomainInfo viaRdap(String domain, String query) {
        JsonNode data;
        try {
            HttpRequest request = HttpRequest.newBuilder(HttpSupport.toUri(bootstrap + query))
                    .timeout(timeout)
                    .header("User-Agent", HttpSupport.USER_AGENT)
                    .header("Accept", "application/rdap+json, application/json")
                    .GET()
                    .build();
            HttpSupport.CappedResponse response = HttpSupport.sendCapped(client, request, MAX_BODY, timeout);
            if (response.statusCode() != 200) {
                return null;
            }
            data = mapper.readTree(response.body());
        } catch (IOException | IllegalArgumentException e) {
            return null;
        }
        return fromRdapJson(domain, data, clock);
    }

    /** Extracts registration date and registrar from an RDAP domain object, as the Python tool does. */
    public static DomainInfo fromRdapJson(String domain, JsonNode data, Clock clock) {
        if (data == null || !data.isObject()) {
            return null;
        }
        String registeredOn = null;
        for (JsonNode event : data.path("events")) {
            if ("registration".equals(event.path("eventAction").asText(null))) {
                registeredOn = event.path("eventDate").asText(null);
                break;
            }
        }
        if (registeredOn == null || registeredOn.isEmpty()) {
            return null;
        }
        OffsetDateTime created;
        try {
            created = OffsetDateTime.parse(registeredOn.replace("Z", "+00:00"));
        } catch (DateTimeParseException e) {
            // Python would either fail to parse or fail to subtract a naive date; both end in "no data".
            return null;
        }
        long seconds = Duration.between(created, OffsetDateTime.now(clock)).getSeconds();
        int ageDays = (int) Math.floorDiv(seconds, 86_400L);

        String registrar = null;
        for (JsonNode entity : data.path("entities")) {
            boolean isRegistrar = false;
            for (JsonNode role : entity.path("roles")) {
                if ("registrar".equals(role.asText())) {
                    isRegistrar = true;
                }
            }
            if (isRegistrar) {
                JsonNode vcard = entity.path("vcardArray");
                if (vcard.isArray() && vcard.size() > 1) {
                    for (JsonNode field : vcard.get(1)) {
                        if ("fn".equals(field.path(0).asText(null))) {
                            registrar = field.path(3).asText(null);
                            break;
                        }
                    }
                }
                break;
            }
        }
        return new DomainInfo(domain, created.toLocalDate().toString(), ageDays, registrar, null);
    }
}
