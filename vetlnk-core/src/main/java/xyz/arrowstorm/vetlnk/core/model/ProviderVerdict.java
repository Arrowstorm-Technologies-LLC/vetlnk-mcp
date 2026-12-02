package xyz.arrowstorm.vetlnk.core.model;

/** Verdict from an optional, key-gated reputation provider (VirusTotal, urlscan.io). */
public record ProviderVerdict(
        String provider,
        boolean available,
        Integer malicious,
        Integer suspicious,
        Integer harmless,
        Integer totalEngines,
        String permalink,
        String screenshotUrl,
        String note,
        String error) {

    public static ProviderVerdict unavailable(String provider, String note) {
        return new ProviderVerdict(provider, false, null, null, null, null, null, null, note, null);
    }

    public static ProviderVerdict note(String provider, String note) {
        return new ProviderVerdict(provider, true, null, null, null, null, null, null, note, null);
    }

    public static ProviderVerdict error(String provider, String error) {
        return new ProviderVerdict(provider, true, null, null, null, null, null, null, null, error);
    }
}
