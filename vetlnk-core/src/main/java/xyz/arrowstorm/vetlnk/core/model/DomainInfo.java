package xyz.arrowstorm.vetlnk.core.model;

/** Registration age of the final host's domain. */
public record DomainInfo(String domain, String registeredOn, Integer ageDays, String registrar, String error) {

    public static DomainInfo failed(String domain, String error) {
        return new DomainInfo(domain, null, null, null, error);
    }
}
