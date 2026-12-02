package xyz.arrowstorm.vetlnk.core.model;

/** Certificate details for an https hop, captured without trusting the chain. */
public record TlsInfo(
        String issuer,
        String subject,
        String notBefore,
        String notAfter,
        Integer ageDays,
        boolean selfSigned,
        boolean sanMismatch,
        String error) {

    public static TlsInfo failed(String error) {
        return new TlsInfo(null, null, null, null, null, false, false, error);
    }
}
