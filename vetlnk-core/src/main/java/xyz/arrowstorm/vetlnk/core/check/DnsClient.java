package xyz.arrowstorm.vetlnk.core.check;

import java.util.ArrayList;
import java.util.Hashtable;
import java.util.List;
import javax.naming.NameNotFoundException;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;

/** Minimal DNS lookup interface, so the DNS-based checks can be tested without a network. */
@FunctionalInterface
public interface DnsClient {

    /** The name does not exist (NXDOMAIN). */
    final class NxDomainException extends Exception {
        private static final long serialVersionUID = 1L;

        public NxDomainException(String name) {
            super("The DNS query name does not exist: " + name);
        }
    }

    /** Any other resolution failure (timeout, SERVFAIL, no resolver). */
    final class DnsException extends Exception {
        private static final long serialVersionUID = 1L;

        public DnsException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * Returns the record values of {@code type} for {@code name}; an empty list means the name
     * exists but has no such records (dnspython's NoAnswer).
     */
    List<String> lookup(String name, String type) throws NxDomainException, DnsException;

    /** The JDK's built-in DNS provider (JNDI), which reads the system resolver configuration. */
    static DnsClient system(int timeoutMillis) {
        return (name, type) -> {
            Hashtable<String, String> env = new Hashtable<>();
            env.put("java.naming.factory.initial", "com.sun.jndi.dns.DnsContextFactory");
            env.put("java.naming.provider.url", "dns:");
            env.put("com.sun.jndi.dns.timeout.initial", Integer.toString(Math.max(100, timeoutMillis / 4)));
            env.put("com.sun.jndi.dns.timeout.retries", "2");
            DirContext ctx = null;
            try {
                ctx = new InitialDirContext(env);
                Attributes attrs = ctx.getAttributes(name, new String[] {type});
                Attribute attr = attrs.get(type);
                List<String> values = new ArrayList<>();
                if (attr != null) {
                    NamingEnumeration<?> all = attr.getAll();
                    while (all.hasMore()) {
                        values.add(String.valueOf(all.next()));
                    }
                }
                return values;
            } catch (NameNotFoundException e) {
                throw new NxDomainException(name);
            } catch (NamingException e) {
                String message = e.getExplanation() != null ? e.getExplanation() : e.toString();
                throw new DnsException(message, e);
            } finally {
                if (ctx != null) {
                    try {
                        ctx.close();
                    } catch (NamingException ignored) {
                        // closing a stateless DNS context cannot meaningfully fail
                    }
                }
            }
        };
    }

    /**
     * Joins the character-strings of one TXT record the way dnspython's {@code b"".join(strings)}
     * does. JNDI renders them as space-separated, possibly quoted segments.
     */
    static String joinTxt(String raw) {
        if (raw.indexOf('"') < 0) {
            return raw;
        }
        StringBuilder out = new StringBuilder();
        boolean inQuotes = false;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '\\' && inQuotes && i + 1 < raw.length()) {
                out.append(raw.charAt(++i));
            } else if (c == '"') {
                inQuotes = !inQuotes;
            } else if (inQuotes || c != ' ') {
                out.append(c);
            }
        }
        return out.toString();
    }
}
