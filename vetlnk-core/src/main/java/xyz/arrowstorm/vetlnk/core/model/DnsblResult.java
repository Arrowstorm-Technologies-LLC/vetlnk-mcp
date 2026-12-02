package xyz.arrowstorm.vetlnk.core.model;

/** Result of one DNS blocklist zone query. */
public record DnsblResult(String listName, boolean listed, String detail, String error) {

    public static DnsblResult notListed(String listName) {
        return new DnsblResult(listName, false, null, null);
    }
}
