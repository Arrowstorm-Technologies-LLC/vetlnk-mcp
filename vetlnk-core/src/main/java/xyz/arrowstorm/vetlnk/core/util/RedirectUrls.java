package xyz.arrowstorm.vetlnk.core.util;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Computes the next URL of a redirect the way httpx does: RFC 3986 reference resolution, the
 * "scheme but no host" repair, fragment carry-over, and httpx's normalization (lower-case scheme
 * and host, default ports dropped, unsafe characters percent-encoded).
 *
 * <p>{@link java.net.URI#resolve} is not used because it mishandles bases with an empty path
 * ({@code http://a.com} + {@code b} would become {@code http://a.comb}).
 */
public final class RedirectUrls {

    private static final Pattern RFC3986 =
            Pattern.compile("^(?:([^:/?#]+):)?(?://([^/?#]*))?([^?#]*)(?:\\?([^#]*))?(?:#(.*))?$", Pattern.DOTALL);

    private RedirectUrls() {
    }

    /** A parsed URI reference; null components are undefined, empty ones are defined but empty. */
    record Ref(String scheme, String authority, String path, String query, String fragment) {

        static Ref parse(String text) {
            Matcher m = RFC3986.matcher(text);
            if (!m.matches()) {
                throw new IllegalArgumentException("Invalid URL: " + text);
            }
            return new Ref(m.group(1), m.group(2), m.group(3), m.group(4), m.group(5));
        }

        String host() {
            if (authority == null) {
                return "";
            }
            String hostPort = authority.substring(authority.lastIndexOf('@') + 1);
            if (hostPort.startsWith("[")) {
                int close = hostPort.indexOf(']');
                return close > 0 ? hostPort.substring(0, close + 1) : hostPort;
            }
            int colon = hostPort.indexOf(':');
            return colon >= 0 ? hostPort.substring(0, colon) : hostPort;
        }

        Ref withAuthorityHost(String host) {
            String userinfo = "";
            String port = "";
            if (authority != null) {
                int at = authority.lastIndexOf('@');
                if (at >= 0) {
                    userinfo = authority.substring(0, at + 1);
                }
                String hostPort = authority.substring(at + 1);
                int portIdx = hostPort.startsWith("[") ? hostPort.indexOf("]:") + 1 : hostPort.indexOf(':');
                if (portIdx > 0) {
                    port = hostPort.substring(portIdx);
                }
            }
            String newPath = path.isEmpty() || path.startsWith("/") ? path : "/" + path;
            return new Ref(scheme, userinfo + host + port, newPath, query, fragment);
        }

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder();
            if (scheme != null) {
                sb.append(scheme).append(':');
            }
            if (authority != null) {
                sb.append("//").append(authority);
            }
            sb.append(path);
            if (query != null) {
                sb.append('?').append(query);
            }
            if (fragment != null) {
                sb.append('#').append(fragment);
            }
            return sb.toString();
        }
    }

    /** The URL httpx would request next when {@code currentUrl} answers with {@code location}. */
    public static String next(String currentUrl, String location) {
        Ref base = normalize(Ref.parse(currentUrl));
        Ref loc = Ref.parse(location);
        Ref target;
        if (loc.scheme() != null && loc.host().isEmpty()) {
            loc = loc.withAuthorityHost(base.host());
        }
        if (loc.scheme() == null) {
            target = resolve(base, loc);
        } else {
            target = new Ref(loc.scheme(), loc.authority(), removeDotSegments(loc.path()), loc.query(), loc.fragment());
        }
        if (base.fragment() != null && !base.fragment().isEmpty()
                && (target.fragment() == null || target.fragment().isEmpty())) {
            target = new Ref(target.scheme(), target.authority(), target.path(), target.query(), base.fragment());
        }
        return normalize(target).toString();
    }

    /** RFC 3986 section 5.2.2. */
    static Ref resolve(Ref base, Ref r) {
        if (r.authority() != null) {
            return new Ref(base.scheme(), r.authority(), removeDotSegments(r.path()), r.query(), r.fragment());
        }
        if (r.path().isEmpty()) {
            return new Ref(base.scheme(), base.authority(), base.path(), r.query() != null ? r.query() : base.query(),
                    r.fragment());
        }
        String path;
        if (r.path().startsWith("/")) {
            path = removeDotSegments(r.path());
        } else {
            path = removeDotSegments(merge(base, r.path()));
        }
        return new Ref(base.scheme(), base.authority(), path, r.query(), r.fragment());
    }

    private static String merge(Ref base, String relPath) {
        if (base.authority() != null && base.path().isEmpty()) {
            return "/" + relPath;
        }
        int slash = base.path().lastIndexOf('/');
        return slash >= 0 ? base.path().substring(0, slash + 1) + relPath : relPath;
    }

    /** RFC 3986 section 5.2.4. */
    static String removeDotSegments(String path) {
        if (path.isEmpty()) {
            return path;
        }
        String input = path;
        Deque<String> output = new ArrayDeque<>();
        while (!input.isEmpty()) {
            if (input.startsWith("../")) {
                input = input.substring(3);
            } else if (input.startsWith("./")) {
                input = input.substring(2);
            } else if (input.startsWith("/./")) {
                input = input.substring(2);
            } else if (input.equals("/.")) {
                input = "/";
            } else if (input.startsWith("/../")) {
                input = input.substring(3);
                if (!output.isEmpty()) {
                    output.removeLast();
                }
            } else if (input.equals("/..")) {
                input = "/";
                if (!output.isEmpty()) {
                    output.removeLast();
                }
            } else if (input.equals(".") || input.equals("..")) {
                input = "";
            } else {
                int start = input.startsWith("/") ? 1 : 0;
                int next = input.indexOf('/', start);
                String segment = next < 0 ? input : input.substring(0, next);
                output.addLast(segment);
                input = next < 0 ? "" : input.substring(next);
            }
        }
        return String.join("", output);
    }

    private static Ref normalize(Ref ref) {
        String scheme = ref.scheme() == null ? null : ref.scheme().toLowerCase(Locale.ROOT);
        String authority = ref.authority();
        if (authority != null) {
            int at = authority.lastIndexOf('@');
            String userinfo = at >= 0 ? authority.substring(0, at + 1) : "";
            String hostPort = authority.substring(at + 1);
            String host;
            String port = "";
            if (hostPort.startsWith("[")) {
                int close = hostPort.indexOf(']');
                host = close > 0 ? hostPort.substring(0, close + 1) : hostPort;
                String rest = close > 0 ? hostPort.substring(close + 1) : "";
                port = rest.startsWith(":") ? rest.substring(1) : "";
            } else {
                int colon = hostPort.indexOf(':');
                host = colon >= 0 ? hostPort.substring(0, colon) : hostPort;
                port = colon >= 0 ? hostPort.substring(colon + 1) : "";
            }
            host = host.toLowerCase(Locale.ROOT);
            if (("http".equals(scheme) && port.equals("80")) || ("https".equals(scheme) && port.equals("443"))
                    || port.isEmpty()) {
                port = "";
            } else {
                port = ":" + port;
            }
            authority = userinfo + host + port;
        }
        return new Ref(scheme, authority, encode(ref.path(), "/:@!$&'()*+,;=[]"), ref.query() == null ? null
                : encode(ref.query(), "/?:@!$&'()*+,;=[]"), ref.fragment() == null ? null
                : encode(ref.fragment(), "/?:@!$&'()*+,;=[]#"));
    }

    private static String encode(String text, String safe) {
        StringBuilder out = new StringBuilder(text.length());
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < bytes.length; i++) {
            int c = bytes[i] & 0xFF;
            boolean unreserved = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || c == '-' || c == '.' || c == '_' || c == '~';
            boolean pctTriplet = c == '%' && i + 2 < bytes.length && isHex(bytes[i + 1]) && isHex(bytes[i + 2]);
            if (unreserved || pctTriplet || (c < 0x80 && safe.indexOf(c) >= 0)) {
                out.append((char) c);
            } else {
                out.append('%').append(String.format(Locale.ROOT, "%02X", c));
            }
        }
        return out.toString();
    }

    private static boolean isHex(byte b) {
        return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
    }
}
