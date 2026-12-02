package xyz.arrowstorm.vetlnk.core.model;

/** What the final hop serves, typed from magic bytes rather than from headers. */
public record FileInfo(
        String declaredFilename,
        String declaredContentType,
        Long contentLength,
        String trueType,
        String trueTypeSource,
        boolean typeMismatch,
        String riskNote,
        String hostingDomain) {

    public FileInfo {
        trueTypeSource = trueTypeSource == null ? "magic-bytes" : trueTypeSource;
    }
}
