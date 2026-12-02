package xyz.arrowstorm.vetlnk.core.check;

import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.x500.X500Principal;
import xyz.arrowstorm.vetlnk.core.model.TlsInfo;
import xyz.arrowstorm.vetlnk.core.util.IpLiteral;

/**
 * Reads the leaf certificate a host presents, without validating it: the point is to inspect
 * self-signed or mismatched certificates, not to fail the handshake before seeing them. Nothing is
 * sent over the connection besides the TLS handshake.
 */
public final class TlsInspector {

    private static final DateTimeFormatter ISO = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ssxxx");

    private final Duration timeout;
    private final Clock clock;

    public TlsInspector(Duration timeout, Clock clock) {
        this.timeout = timeout;
        this.clock = clock;
    }

    public TlsInspector() {
        this(Duration.ofSeconds(10), Clock.systemUTC());
    }

    public TlsInfo inspect(String hostname, int port) {
        try {
            X509Certificate cert = fetchLeaf(hostname, port);
            if (cert == null) {
                return TlsInfo.failed("no certificate returned");
            }
            return describe(cert, hostname, clock);
        } catch (Exception e) {
            return TlsInfo.failed(e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
        }
    }

    /** Builds the TLS summary for a certificate; public for tests with generated certificates. */
    public static TlsInfo describe(X509Certificate cert, String hostname, Clock clock) throws Exception {
        String issuer = cert.getIssuerX500Principal().getName(X500Principal.RFC2253);
        String subject = cert.getSubjectX500Principal().getName(X500Principal.RFC2253);
        OffsetDateTime notBefore = cert.getNotBefore().toInstant().atOffset(ZoneOffset.UTC);
        OffsetDateTime notAfter = cert.getNotAfter().toInstant().atOffset(ZoneOffset.UTC);
        long seconds = Duration.between(notBefore, OffsetDateTime.now(clock)).getSeconds();
        int ageDays = (int) Math.floorDiv(seconds, 86_400L);
        boolean selfSigned = !issuer.isEmpty() && issuer.equals(subject);

        List<String> sans = new ArrayList<>();
        Collection<List<?>> altNames = cert.getSubjectAlternativeNames();
        if (altNames != null) {
            for (List<?> entry : altNames) {
                if (entry.size() >= 2 && Integer.valueOf(2).equals(entry.get(0))) {
                    sans.add(String.valueOf(entry.get(1)));
                }
            }
        }
        boolean sanMismatch = !sans.isEmpty() && sans.stream().noneMatch(
                san -> hostname.equals(san) || (san.startsWith("*.") && hostname.endsWith(san.substring(1))));

        return new TlsInfo(issuer.isEmpty() ? null : issuer, subject.isEmpty() ? null : subject,
                notBefore.format(ISO), notAfter.format(ISO), ageDays, selfSigned, sanMismatch, null);
    }

    private X509Certificate fetchLeaf(String hostname, int port) throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[] {new InspectOnlyTrustManager()}, new SecureRandom());
        int millis = (int) timeout.toMillis();
        try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket()) {
            socket.connect(new InetSocketAddress(hostname, port), millis);
            socket.setSoTimeout(millis);
            if (!IpLiteral.isIp(hostname)) {
                SSLParameters params = socket.getSSLParameters();
                params.setServerNames(List.of(new SNIHostName(hostname)));
                socket.setSSLParameters(params);
            }
            socket.startHandshake();
            Certificate[] chain = socket.getSession().getPeerCertificates();
            return chain.length > 0 && chain[0] instanceof X509Certificate x509 ? x509 : null;
        }
    }

    /**
     * Accepts any certificate. Used only to read what the server presents; no application data is
     * ever exchanged over this connection, so trust is never extended to it.
     */
    private static final class InspectOnlyTrustManager implements X509TrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
            // inspection only
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
            // inspection only
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
