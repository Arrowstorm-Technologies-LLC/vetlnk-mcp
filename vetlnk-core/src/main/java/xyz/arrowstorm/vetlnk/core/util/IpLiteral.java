package xyz.arrowstorm.vetlnk.core.util;

/**
 * Strict IP-literal check that mirrors Python's {@code ipaddress.ip_address(str)}: dotted-quad
 * IPv4 without leading zeros, or IPv6 (with optional embedded IPv4 and scope id). Never touches
 * DNS, unlike {@link java.net.InetAddress#getByName}.
 */
public final class IpLiteral {
    private static final int HEXTETS = 8;

    private IpLiteral() {
    }

    public static boolean isIp(String text) {
        return isIpv4(text) || isIpv6(text);
    }

    public static boolean isIpv4(String text) {
        return ipv4ToInt(text) >= 0;
    }

    /** Returns the address as an unsigned value, or -1 if the text is not a valid IPv4 literal. */
    static long ipv4ToInt(String text) {
        if (text == null || text.isEmpty() || text.indexOf('/') >= 0) {
            return -1;
        }
        String[] octets = text.split("\\.", -1);
        if (octets.length != 4) {
            return -1;
        }
        long value = 0;
        for (String octet : octets) {
            int parsed = parseOctet(octet);
            if (parsed < 0) {
                return -1;
            }
            value = (value << 8) | parsed;
        }
        return value;
    }

    private static int parseOctet(String octet) {
        if (octet.isEmpty() || octet.length() > 3) {
            return -1;
        }
        for (int i = 0; i < octet.length(); i++) {
            char c = octet.charAt(i);
            if (c < '0' || c > '9') {
                return -1;
            }
        }
        if (!octet.equals("0") && octet.charAt(0) == '0') {
            return -1;
        }
        int value = Integer.parseInt(octet);
        return value > 255 ? -1 : value;
    }

    public static boolean isIpv6(String text) {
        if (text == null || text.indexOf('/') >= 0) {
            return false;
        }
        String address = text;
        int percent = text.indexOf('%');
        if (percent >= 0) {
            String scope = text.substring(percent + 1);
            if (scope.isEmpty() || scope.indexOf('%') >= 0) {
                return false;
            }
            address = text.substring(0, percent);
        }
        if (address.isEmpty() || address.length() > 45) {
            return false;
        }
        // Python splits with maxsplit=9, so at most 10 parts survive; more colons fail below.
        java.util.List<String> parts = new java.util.ArrayList<>(java.util.Arrays.asList(splitMax(address, ':', HEXTETS + 1)));
        if (parts.size() < 3) {
            return false;
        }
        String last = parts.get(parts.size() - 1);
        if (last.indexOf('.') >= 0) {
            long v4 = ipv4ToInt(last);
            if (v4 < 0) {
                return false;
            }
            parts.remove(parts.size() - 1);
            parts.add(Long.toHexString((v4 >> 16) & 0xFFFF));
            parts.add(Long.toHexString(v4 & 0xFFFF));
        }
        if (parts.size() > HEXTETS + 1) {
            return false;
        }
        Integer skipIndex = null;
        for (int i = 1; i < parts.size() - 1; i++) {
            if (parts.get(i).isEmpty()) {
                if (skipIndex != null) {
                    return false;
                }
                skipIndex = i;
            }
        }
        int partsHi;
        int partsLo;
        if (skipIndex != null) {
            partsHi = skipIndex;
            partsLo = parts.size() - skipIndex - 1;
            if (parts.get(0).isEmpty()) {
                partsHi--;
                if (partsHi != 0) {
                    return false;
                }
            }
            if (parts.get(parts.size() - 1).isEmpty()) {
                partsLo--;
                if (partsLo != 0) {
                    return false;
                }
            }
            if (HEXTETS - (partsHi + partsLo) < 1) {
                return false;
            }
        } else {
            if (parts.size() != HEXTETS || parts.get(0).isEmpty() || parts.get(parts.size() - 1).isEmpty()) {
                return false;
            }
            partsHi = parts.size();
            partsLo = 0;
        }
        for (int i = 0; i < partsHi; i++) {
            if (!isHextet(parts.get(i))) {
                return false;
            }
        }
        for (int i = parts.size() - partsLo; i < parts.size(); i++) {
            if (!isHextet(parts.get(i))) {
                return false;
            }
        }
        return true;
    }

    private static boolean isHextet(String hextet) {
        if (hextet.isEmpty() || hextet.length() > 4) {
            return false;
        }
        for (int i = 0; i < hextet.length(); i++) {
            char c = hextet.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    /** Python {@code str.split(sep, maxsplit)}: at most {@code maxSplit} splits, keeping empties. */
    private static String[] splitMax(String text, char sep, int maxSplit) {
        java.util.List<String> out = new java.util.ArrayList<>();
        int start = 0;
        int splits = 0;
        while (splits < maxSplit) {
            int idx = text.indexOf(sep, start);
            if (idx < 0) {
                break;
            }
            out.add(text.substring(start, idx));
            start = idx + 1;
            splits++;
        }
        out.add(text.substring(start));
        return out.toArray(String[]::new);
    }
}
