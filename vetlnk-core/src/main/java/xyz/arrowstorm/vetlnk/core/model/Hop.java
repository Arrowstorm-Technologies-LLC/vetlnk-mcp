package xyz.arrowstorm.vetlnk.core.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/** One request in a manually followed redirect chain. */
public record Hop(
        String url,
        Integer statusCode,
        Map<String, String> headers,
        double elapsedMs,
        String ip,
        String asn,
        String asnOrg,
        TlsInfo tls,
        String error) {

    public Hop {
        headers = headers == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(headers));
    }

    /** A hop that carries only an error (no response was received). */
    public static Hop failed(String url, double elapsedMs, String ip, String error) {
        return new Hop(url, null, Map.of(), elapsedMs, ip, null, null, null, error);
    }

    /** A plain successful hop with no network metadata, mostly useful in tests. */
    public static Hop of(String url, int statusCode) {
        return new Hop(url, statusCode, Map.of(), 0.0, null, null, null, null, null);
    }
}
