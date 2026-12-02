package xyz.arrowstorm.vetlnk.core.check;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import xyz.arrowstorm.vetlnk.core.model.FileInfo;
import xyz.arrowstorm.vetlnk.core.util.HttpSupport;
import xyz.arrowstorm.vetlnk.core.util.HttpSupport.CappedResponse;
import xyz.arrowstorm.vetlnk.core.util.Py;
import xyz.arrowstorm.vetlnk.core.util.UrlParts;

/**
 * Determines the true type of a linked file without downloading it: a HEAD request, then (if
 * the headers are not plainly a web page) a ranged GET whose read is capped at 256 bytes, matched
 * against magic-byte signatures instead of trusting Content-Type.
 */
public final class FileTypeProbe {

    public static final int RANGE_BYTES = 256;

    public static final String PE = "Windows PE executable (.exe/.dll/.scr/.com)";
    public static final String ELF = "Linux ELF executable/library";
    public static final String SHEBANG = "Script with shebang (shell/interpreter)";
    private static final String ARCHIVE_NOTE =
            "Archives can hide executables inside — inspect contents before extracting/running.";
    private static final String IMAGE_NOTE = "Image file — low inherent execution risk.";
    private static final String MACHO_NOTE =
            "This is a macOS executable — running it grants it full access to your system.";
    private static final String OLE = "Legacy MS Office / OLE compound file (.doc/.xls/.ppt/.msi)";

    /** A magic-byte signature, its true-type label and the plain-language risk note. */
    public record Signature(byte[] magic, int offset, String label, String note) {
    }

    public static final List<Signature> SIGNATURES = List.of(
            sig(bytes('M', 'Z'), PE, "This is a Windows executable — running it grants it full access to your system."),
            sig(bytes(0x7f, 'E', 'L', 'F'), ELF,
                    "This is a native Linux executable — running it grants it full access to your system."),
            sig(bytes('%', 'P', 'D', 'F', '-'), "PDF document",
                    "PDFs can embed scripts — treat unexpected ones with caution."),
            sig(bytes('P', 'K', 3, 4), "ZIP archive (or Office/JAR/APK container)", ARCHIVE_NOTE),
            sig(bytes('P', 'K', 5, 6), "ZIP archive (empty)", "Empty ZIP container."),
            sig(bytes('R', 'a', 'r', '!', 0x1a, 0x07), "RAR archive", ARCHIVE_NOTE),
            sig(bytes('7', 'z', 0xbc, 0xaf, 0x27, 0x1c), "7-Zip archive", ARCHIVE_NOTE),
            sig(bytes(0x1f, 0x8b), "GZIP archive", "Compressed archive — inspect contents before extracting."),
            sig(bytes(0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1), OLE,
                    "Legacy Office documents can carry macros — treat unexpected ones with caution."),
            sig(bytes(0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'), "PNG image", IMAGE_NOTE),
            sig(bytes(0xff, 0xd8, 0xff), "JPEG image", IMAGE_NOTE),
            sig(bytes('G', 'I', 'F', '8', '7', 'a'), "GIF image", IMAGE_NOTE),
            sig(bytes('G', 'I', 'F', '8', '9', 'a'), "GIF image", IMAGE_NOTE),
            sig(bytes('%', '!', 'P', 'S'), "PostScript document", "Document file."),
            sig(bytes('#', '!'), SHEBANG,
                    "This is an executable script — running it executes arbitrary commands as you."),
            sig(bytes(0xca, 0xfe, 0xba, 0xbe), "Java class / Mach-O fat binary",
                    "This is executable code — running it grants it full access to your system."),
            sig(bytes(0xfe, 0xed, 0xfa, 0xce), "Mach-O executable (32-bit)", MACHO_NOTE),
            sig(bytes(0xfe, 0xed, 0xfa, 0xcf), "Mach-O executable (64-bit)", MACHO_NOTE),
            sig(bytes(0xcf, 0xfa, 0xed, 0xfe), "Mach-O executable (64-bit, little-endian)", MACHO_NOTE));

    /** Declared extensions mapped to the true types they should have; others are not compared. */
    static final Map<String, Set<String>> EXT_EXPECTATION = Map.of(
            "pdf", Set.of("PDF document"),
            "png", Set.of("PNG image"),
            "jpg", Set.of("JPEG image"),
            "jpeg", Set.of("JPEG image"),
            "gif", Set.of("GIF image"),
            "zip", Set.of("ZIP archive (or Office/JAR/APK container)", "ZIP archive (empty)"),
            "doc", Set.of(OLE),
            "xls", Set.of(OLE),
            "ppt", Set.of(OLE));

    /** Extensions people expect not to be executable; an executable behind one is the red flag. */
    static final Set<String> NON_EXECUTABLE_EXTENSIONS = Set.of(
            "pdf", "png", "jpg", "jpeg", "gif", "txt", "csv", "doc", "docx", "xls", "xlsx",
            "ppt", "pptx", "mp3", "mp4", "mov", "avi", "log", "json", "xml");

    static final Set<String> EXECUTABLE_TYPE_LABELS = Set.of(
            PE, ELF, SHEBANG, "Java class / Mach-O fat binary", "Mach-O executable (32-bit)",
            "Mach-O executable (64-bit)", "Mach-O executable (64-bit, little-endian)");

    private final HttpClient client;
    private final Duration timeout;

    /** @param client a client that follows redirects (the probe follows them, like the original) */
    public FileTypeProbe(HttpClient client, Duration timeout) {
        this.client = client;
        this.timeout = timeout;
    }

    public FileTypeProbe() {
        this(HttpSupport.newClient(true, HttpSupport.DEFAULT_TIMEOUT), HttpSupport.DEFAULT_TIMEOUT);
    }

    /** First signature that matches, or null. */
    public static Signature matchSignature(byte[] chunk) {
        for (Signature s : SIGNATURES) {
            int end = s.offset() + s.magic().length;
            if (chunk.length >= end && Arrays.equals(chunk, s.offset(), end, s.magic(), 0, s.magic().length)) {
                return s;
            }
        }
        return null;
    }

    /** File name from Content-Disposition, else the last URL path segment (both percent-decoded). */
    public static String declaredFilename(String url, String contentDisposition) {
        String disposition = contentDisposition == null ? "" : contentDisposition;
        int idx = disposition.indexOf("filename=");
        if (idx >= 0) {
            String name = strip(disposition.substring(idx + "filename=".length()).strip(), "\"; ");
            if (!name.isEmpty()) {
                return Py.unquote(name);
            }
        }
        String path = UrlParts.split(url).path();
        String last = path.substring(path.lastIndexOf('/') + 1);
        return last.isEmpty() ? null : Py.unquote(last);
    }

    /** Whether a declared file name disagrees with the true type found in its magic bytes. */
    public static boolean isTypeMismatch(String filename, String trueType) {
        if (filename == null || !filename.contains(".")) {
            return false;
        }
        String ext = Py.lower(filename.substring(filename.lastIndexOf('.') + 1));
        Set<String> expected = EXT_EXPECTATION.get(ext);
        if (expected != null && !expected.isEmpty() && !expected.contains(trueType)) {
            return true;
        }
        return NON_EXECUTABLE_EXTENSIONS.contains(ext) && EXECUTABLE_TYPE_LABELS.contains(trueType);
    }

    /**
     * Probes {@code url}. Returns null when nothing file-like was found (a web page, an
     * unrecognized body, a failed request), as the Python tool does.
     */
    public FileInfo probe(String url) {
        try {
            CappedResponse head = HttpSupport.sendCapped(client, request(url).method("HEAD", HttpRequest.BodyPublishers.noBody()).build(), 0, timeout);
            String contentType = firstToken(head.header("content-type"));
            Long contentLength = parseLength(head.header("content-length"));
            boolean ambiguous = contentType.isEmpty()
                    || contentType.equals("application/octet-stream")
                    || contentType.equals("binary/octet-stream");

            String trueType = null;
            String riskNote = null;
            CappedResponse headersSource = head;
            if (ambiguous || !(contentType.equals("text/html") || contentType.equals("text/plain"))) {
                CappedResponse ranged = HttpSupport.sendCapped(client,
                        request(url).header("Range", "bytes=0-" + (RANGE_BYTES - 1)).GET().build(), RANGE_BYTES, timeout);
                if (ranged.statusCode() != 200 && ranged.statusCode() != 206) {
                    return null;
                }
                byte[] chunk = ranged.body();
                if (chunk.length == 0) {
                    return null;
                }
                Signature match = matchSignature(chunk);
                if (match != null) {
                    trueType = match.label();
                    riskNote = match.note();
                }
                headersSource = ranged;
                if (contentLength == null) {
                    contentLength = parseLength(ranged.header("content-length"));
                }
            }
            if (trueType == null) {
                return null;
            }
            String filename = declaredFilename(url, headersSource.header("content-disposition"));
            return new FileInfo(filename, contentType.isEmpty() ? null : contentType, contentLength, trueType,
                    "magic-bytes", isTypeMismatch(filename, trueType), riskNote, UrlParts.split(url).hostname());
        } catch (IOException e) {
            return null;
        }
    }

    private HttpRequest.Builder request(String url) {
        return HttpRequest.newBuilder(HttpSupport.toUri(url)).timeout(timeout).header("User-Agent", HttpSupport.USER_AGENT);
    }

    private static String firstToken(String contentType) {
        if (contentType == null) {
            return "";
        }
        int semi = contentType.indexOf(';');
        return (semi >= 0 ? contentType.substring(0, semi) : contentType).strip();
    }

    private static Long parseLength(String value) {
        return value == null ? null : Long.parseLong(value.strip());
    }

    private static String strip(String s, String chars) {
        int start = 0;
        int end = s.length();
        while (start < end && chars.indexOf(s.charAt(start)) >= 0) {
            start++;
        }
        while (end > start && chars.indexOf(s.charAt(end - 1)) >= 0) {
            end--;
        }
        return s.substring(start, end);
    }

    private static Signature sig(byte[] magic, String label, String note) {
        return new Signature(magic, 0, label, note);
    }

    private static byte[] bytes(int... values) {
        byte[] out = new byte[values.length];
        for (int i = 0; i < values.length; i++) {
            out[i] = (byte) values[i];
        }
        return out;
    }
}
