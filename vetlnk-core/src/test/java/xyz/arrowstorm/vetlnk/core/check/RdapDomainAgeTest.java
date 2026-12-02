package xyz.arrowstorm.vetlnk.core.check;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import xyz.arrowstorm.vetlnk.core.TestHttpServer;
import xyz.arrowstorm.vetlnk.core.model.DomainInfo;
import xyz.arrowstorm.vetlnk.core.util.HttpSupport;

class RdapDomainAgeTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-01T12:00:00Z"), ZoneOffset.UTC);
    private static final String RDAP = """
            {"events":[{"eventAction":"last changed","eventDate":"2026-01-01T00:00:00Z"},
                       {"eventAction":"registration","eventDate":"2026-11-28T18:00:00Z"}],
             "entities":[{"roles":["registrant"]},
                         {"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],
                                                                     ["fn",{},"text","Example Registrar, Inc."]]]}]}
            """;

    private TestHttpServer server;
    private RdapDomainAge rdap;

    @BeforeEach
    void setUp() {
        server = new TestHttpServer();
        rdap = new RdapDomainAge(HttpSupport.newClient(true, Duration.ofSeconds(5)), server.url("/domain/"),
                Duration.ofSeconds(5), CLOCK);
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    @Test
    void parsesRegistrationDateAgeAndRegistrar() {
        server.route("/domain/fresh.example", ex -> TestHttpServer.respond(ex, 200, Map.of(), RDAP));
        DomainInfo info = rdap.lookup("fresh.example");
        assertEquals("2026-11-28", info.registeredOn());
        assertEquals(2, info.ageDays());
        assertEquals("Example Registrar, Inc.", info.registrar());
        assertNull(info.error());
    }

    @Test
    void ageFloorsPartialDaysLikePythonTimedelta() {
        server.route("/domain/new.example", ex -> TestHttpServer.respond(ex, 200, Map.of(),
                "{\"events\":[{\"eventAction\":\"registration\",\"eventDate\":\"2026-12-01T00:00:01Z\"}]}"));
        assertEquals(0, rdap.lookup("new.example").ageDays());
    }

    @Test
    void notFoundIsAnErrorEntry() {
        server.route("/domain/", ex -> TestHttpServer.respond(ex, 404, Map.of(), "{}"));
        DomainInfo info = rdap.lookup("missing.example");
        assertEquals(RdapDomainAge.FAILURE, info.error());
        assertNull(info.ageDays());
    }

    @Test
    void subdomainFallsBackToItsRegisteredParent() {
        java.util.List<String> asked = new java.util.concurrent.CopyOnWriteArrayList<>();
        server.route("/domain/", ex -> {
            String name = ex.getRequestURI().getPath().substring("/domain/".length());
            asked.add(name);
            if (name.equals("fresh.example")) {
                TestHttpServer.respond(ex, 200, Map.of(), RDAP);
            } else {
                TestHttpServer.respond(ex, 404, Map.of(), "{}");
            }
        });
        DomainInfo info = rdap.lookup("a.www.fresh.example");
        assertEquals("a.www.fresh.example", info.domain());
        assertEquals("2026-11-28", info.registeredOn());
        assertEquals(java.util.List.of("a.www.fresh.example", "www.fresh.example", "fresh.example"), asked);
    }

    @Test
    void missingRegistrationEventIsAnErrorEntry() {
        server.route("/domain/odd.example", ex -> TestHttpServer.respond(ex, 200, Map.of(), "{\"events\":[]}"));
        assertEquals(RdapDomainAge.FAILURE, rdap.lookup("odd.example").error());
    }
}
