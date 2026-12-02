package xyz.arrowstorm.vetlnk.core.util;

import java.io.ByteArrayOutputStream;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Small helpers that reproduce Python standard-library behavior the original tool relies on,
 * so report text and heuristic decisions come out the same in both languages.
 */
public final class Py {
    private Py() {
    }

    /** Python {@code str(x)} for the value types the reports interpolate. */
    public static String str(Object value) {
        if (value == null) {
            return "None";
        }
        if (value instanceof Boolean b) {
            return b ? "True" : "False";
        }
        return value.toString();
    }

    /**
     * Python {@code format(x, ".Nf")}: rounds the exact binary value half-to-even, which is not
     * what {@link String#format} does.
     */
    public static String fixed(double value, int digits) {
        if (Double.isNaN(value)) {
            return "nan";
        }
        if (Double.isInfinite(value)) {
            return value > 0 ? "inf" : "-inf";
        }
        String text = new BigDecimal(value).setScale(digits, RoundingMode.HALF_EVEN).toPlainString();
        if (value < 0 || (value == 0.0 && 1.0 / value < 0)) {
            // BigDecimal drops the sign of a value that rounds to zero; Python keeps it.
            if (!text.startsWith("-")) {
                text = "-" + text;
            }
        }
        return text;
    }

    /** Python {@code sum()} over floats, which uses Neumaier compensated summation since 3.12. */
    public static double fsum(double[] values) {
        double sum = 0.0;
        double compensation = 0.0;
        for (double x : values) {
            double t = sum + x;
            if (Math.abs(sum) >= Math.abs(x)) {
                compensation += (sum - t) + x;
            } else {
                compensation += (x - t) + sum;
            }
            sum = t;
        }
        return sum + compensation;
    }

    /** Number of Unicode code points, which is what Python {@code len(str)} counts. */
    public static int len(String s) {
        return s.codePointCount(0, s.length());
    }

    /** Python {@code urllib.parse.unquote(s)} with UTF-8 and {@code errors="replace"}. */
    public static String unquote(String s) {
        if (s.indexOf('%') < 0) {
            return s;
        }
        StringBuilder out = new StringBuilder(s.length());
        int i = 0;
        while (i < s.length()) {
            // Python only decodes runs of ASCII; non-ASCII characters pass through untouched.
            char c = s.charAt(i);
            if (c >= 0x80) {
                out.append(c);
                i++;
                continue;
            }
            int start = i;
            while (i < s.length() && s.charAt(i) < 0x80) {
                i++;
            }
            out.append(decodeAsciiRun(s.substring(start, i)));
        }
        return out.toString();
    }

    private static String decodeAsciiRun(String run) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(run.length());
        int i = 0;
        while (i < run.length()) {
            char c = run.charAt(i);
            if (c == '%' && isHex(run, i + 1) && isHex(run, i + 2)) {
                bytes.write(Integer.parseInt(run.substring(i + 1, i + 3), 16));
                i += 3;
            } else {
                bytes.write(c);
                i++;
            }
        }
        return decodeUtf8Replacing(bytes.toByteArray());
    }

    private static boolean isHex(String s, int index) {
        if (index >= s.length()) {
            return false;
        }
        return Character.digit(s.charAt(index), 16) >= 0 && s.charAt(index) < 0x80;
    }

    private static String decodeUtf8Replacing(byte[] data) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPLACE)
                    .onUnmappableCharacter(CodingErrorAction.REPLACE)
                    .decode(ByteBuffer.wrap(data))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Python {@code urllib.parse.parse_qsl(qs)} with its defaults: pairs split on {@code &}, pairs
     * without {@code =} and pairs with a blank value are dropped, {@code +} means space.
     */
    public static List<Map.Entry<String, String>> parseQsl(String query) {
        List<Map.Entry<String, String>> pairs = new ArrayList<>();
        if (query == null || query.isEmpty()) {
            return pairs;
        }
        for (String nameValue : query.split("&", -1)) {
            if (nameValue.isEmpty()) {
                continue;
            }
            int eq = nameValue.indexOf('=');
            if (eq < 0) {
                continue;
            }
            String value = nameValue.substring(eq + 1);
            if (value.isEmpty()) {
                continue;
            }
            String name = nameValue.substring(0, eq);
            pairs.add(Map.entry(unquote(name.replace('+', ' ')), unquote(value.replace('+', ' '))));
        }
        return pairs;
    }

    /** Python {@code str.lower()} for the purposes of host and key comparison. */
    public static String lower(String s) {
        return s.toLowerCase(Locale.ROOT);
    }
}
