package xyz.arrowstorm.vetlnk.core.model;

import com.fasterxml.jackson.annotation.JsonPropertyOrder;
import java.util.ArrayList;
import java.util.List;

/**
 * Everything gathered about one input URL. Mutable on purpose, like the Python dataclass:
 * the scan pipeline fills it in stage by stage, then risk synthesis rates it.
 */
@JsonPropertyOrder({
    "input_url", "hops", "final_url", "domain_info", "dnsbl_results", "heuristics", "file_info",
    "provider_verdicts", "detonation", "risk_level", "risk_reasons", "scan_errors"
})
public final class ScanResult {
    private String inputUrl;
    private List<Hop> hops = new ArrayList<>();
    private String finalUrl;
    private DomainInfo domainInfo;
    private List<DnsblResult> dnsblResults = new ArrayList<>();
    private List<HeuristicFinding> heuristics = new ArrayList<>();
    private FileInfo fileInfo;
    private List<ProviderVerdict> providerVerdicts = new ArrayList<>();
    private DetonationResult detonation;
    private RiskLevel riskLevel = RiskLevel.UNKNOWN;
    private List<String> riskReasons = new ArrayList<>();
    private List<String> scanErrors = new ArrayList<>();

    public ScanResult() {
    }

    public ScanResult(String inputUrl) {
        this.inputUrl = inputUrl;
    }

    public String getInputUrl() { return inputUrl; }
    public void setInputUrl(String inputUrl) { this.inputUrl = inputUrl; }

    public List<Hop> getHops() { return hops; }
    public void setHops(List<Hop> hops) { this.hops = new ArrayList<>(hops); }

    public String getFinalUrl() { return finalUrl; }
    public void setFinalUrl(String finalUrl) { this.finalUrl = finalUrl; }

    public DomainInfo getDomainInfo() { return domainInfo; }
    public void setDomainInfo(DomainInfo domainInfo) { this.domainInfo = domainInfo; }

    public List<DnsblResult> getDnsblResults() { return dnsblResults; }
    public void setDnsblResults(List<DnsblResult> dnsblResults) { this.dnsblResults = new ArrayList<>(dnsblResults); }

    public List<HeuristicFinding> getHeuristics() { return heuristics; }
    public void setHeuristics(List<HeuristicFinding> heuristics) { this.heuristics = new ArrayList<>(heuristics); }

    public FileInfo getFileInfo() { return fileInfo; }
    public void setFileInfo(FileInfo fileInfo) { this.fileInfo = fileInfo; }

    public List<ProviderVerdict> getProviderVerdicts() { return providerVerdicts; }
    public void setProviderVerdicts(List<ProviderVerdict> providerVerdicts) { this.providerVerdicts = new ArrayList<>(providerVerdicts); }

    public DetonationResult getDetonation() { return detonation; }
    public void setDetonation(DetonationResult detonation) { this.detonation = detonation; }

    public RiskLevel getRiskLevel() { return riskLevel; }
    public void setRiskLevel(RiskLevel riskLevel) { this.riskLevel = riskLevel; }

    public List<String> getRiskReasons() { return riskReasons; }
    public void setRiskReasons(List<String> riskReasons) { this.riskReasons = new ArrayList<>(riskReasons); }

    public List<String> getScanErrors() { return scanErrors; }
    public void setScanErrors(List<String> scanErrors) { this.scanErrors = new ArrayList<>(scanErrors); }
}
