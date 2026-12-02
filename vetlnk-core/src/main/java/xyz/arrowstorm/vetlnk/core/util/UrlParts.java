package xyz.arrowstorm.vetlnk.core.util;

import java.text.Normalizer;
import java.util.regex.Pattern;

/**
 * A faithful port of Python's {@code urllib.parse.urlsplit} plus its {@code hostname} property.
 *
 * <p>{@link java.net.URI} is deliberately not used: it rejects input that Python accepts (spaces,
 * underscores in hosts, stray brackets in paths) and would make the heuristics silently see an
 * empty host where the Python tool sees a real one.
 */
public record UrlParts(String scheme, String netloc, String path, String query, String fragment) {

    private static final String SCHEME_CHARS =
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.";
    private static final Pattern IPV_FUTURE = Pattern.compile("\\Av[a-fA-F0-9]+\\..+\\z", Pattern.DOTALL);

    /**
     * Splits a URL.
     *
     * @throws IllegalArgumentException where Python raises {@code ValueError} (bad brackets, an
     *     invalid bracketed host, or a netloc that changes under NFKC normalization)
     */
    public static UrlParts split(String url) {
        int begin = 0;
        while (begin < url.length() && url.charAt(begin) <= 0x20) {
            begin++;
        }
        url = url.substring(begin).replace("\t", "").replace("\r", "").replace("\n", "");

        String scheme = "";
        String netloc = "";
        String query = "";
        String fragment = "";

        int colon = url.indexOf(':');
        if (colon > 0 && isAsciiAlpha(url.charAt(0))) {
            boolean valid = true;
            for (int i = 0; i < colon; i++) {
                if (SCHEME_CHARS.indexOf(url.charAt(i)) < 0) {
                    valid = false;
                    break;
                }
            }
            if (valid) {
                scheme = url.substring(0, colon).toLowerCase(java.util.Locale.ROOT);
                url = url.substring(colon + 1);
            }
        }
        if (url.startsWith("//")) {
            int delim = url.length();
            for (char c : new char[] {'/', '?', '#'}) {
                int w = url.indexOf(c, 2);
                if (w >= 0) {
                    delim = Math.min(delim, w);
                }
            }
            netloc = url.substring(2, delim);
            url = url.substring(delim);
            boolean open = netloc.indexOf('[') >= 0;
            boolean close = netloc.indexOf(']') >= 0;
            if (open != close) {
                throw new IllegalArgumentException("Invalid IPv6 URL");
            }
            if (open) {
                checkBracketedNetloc(netloc);
            }
        }
        int hash = url.indexOf('#');
        if (hash >= 0) {
            fragment = url.substring(hash + 1);
            url = url.substring(0, hash);
        }
        int question = url.indexOf('?');
        if (question >= 0) {
            query = url.substring(question + 1);
            url = url.substring(0, question);
        }
        checkNetloc(netloc);
        return new UrlParts(scheme, netloc, url, query, fragment);
    }

    /** Python's {@code hostname}: lowercased, brackets stripped, scope id case kept; null if empty. */
    public String hostname() {
        String host = hostInfo()[0];
        if (host.isEmpty()) {
            return null;
        }
        int percent = host.indexOf('%');
        if (percent < 0) {
            return Py.lower(host);
        }
        return Py.lower(host.substring(0, percent)) + host.substring(percent);
    }

    /** {@code hostname()} or the empty string, matching Python's {@code .hostname or ""}. */
    public String hostnameOrEmpty() {
        String host = hostname();
        return host == null ? "" : host;
    }

    private String[] hostInfo() {
        String hostinfo = netloc.substring(netloc.lastIndexOf('@') + 1);
        int open = hostinfo.indexOf('[');
        String hostname;
        String port;
        if (open >= 0) {
            String bracketed = hostinfo.substring(open + 1);
            int close = bracketed.indexOf(']');
            if (close >= 0) {
                hostname = bracketed.substring(0, close);
                String rest = bracketed.substring(close + 1);
                int c = rest.indexOf(':');
                port = c >= 0 ? rest.substring(c + 1) : "";
            } else {
                hostname = bracketed;
                port = "";
            }
        } else {
            int c = hostinfo.indexOf(':');
            hostname = c >= 0 ? hostinfo.substring(0, c) : hostinfo;
            port = c >= 0 ? hostinfo.substring(c + 1) : "";
        }
        return new String[] {hostname, port};
    }

    private static void checkBracketedNetloc(String netloc) {
        String hostAndPort = netloc.substring(netloc.lastIndexOf('@') + 1);
        int open = hostAndPort.indexOf('[');
        String hostname;
        if (open >= 0) {
            if (open > 0) {
                throw new IllegalArgumentException("Invalid IPv6 URL");
            }
            String bracketed = hostAndPort.substring(open + 1);
            int close = bracketed.indexOf(']');
            String port = close >= 0 ? bracketed.substring(close + 1) : "";
            hostname = close >= 0 ? bracketed.substring(0, close) : bracketed;
            if (!port.isEmpty() && !port.startsWith(":")) {
                throw new IllegalArgumentException("Invalid IPv6 URL");
            }
        } else {
            int c = hostAndPort.indexOf(':');
            hostname = c >= 0 ? hostAndPort.substring(0, c) : hostAndPort;
        }
        checkBracketedHost(hostname);
    }

    private static void checkBracketedHost(String hostname) {
        if (hostname.startsWith("v")) {
            if (!IPV_FUTURE.matcher(hostname).find()) {
                throw new IllegalArgumentException("IPvFuture address is invalid");
            }
        } else if (IpLiteral.isIpv4(hostname)) {
            throw new IllegalArgumentException("An IPv4 address cannot be in brackets");
        } else if (!IpLiteral.isIpv6(hostname)) {
            throw new IllegalArgumentException(
                    "'" + hostname + "' does not appear to be an IPv4 or IPv6 address");
        }
    }

    private static void checkNetloc(String netloc) {
        if (netloc.isEmpty() || netloc.chars().allMatch(ch -> ch < 0x80)) {
            return;
        }
        String n = netloc.replace("@", "").replace(":", "").replace("#", "").replace("?", "");
        String normalized = Normalizer.normalize(n, Normalizer.Form.NFKC);
        if (n.equals(normalized)) {
            return;
        }
        for (char c : "/?#@:".toCharArray()) {
            if (normalized.indexOf(c) >= 0) {
                throw new IllegalArgumentException(
                        "netloc '" + netloc + "' contains invalid characters under NFKC normalization");
            }
        }
    }

    private static boolean isAsciiAlpha(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }
}
