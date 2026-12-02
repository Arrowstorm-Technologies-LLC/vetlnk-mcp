# vetlnk-mcp

A Java 21 port of [vetlnk](https://github.com/Arrowstorm-Technologies-LLC/vetlnk), the
read-only link-vetting tool, packaged three ways:

- **`vetlnk-core`**: the vetting logic as a plain Java library.
- **`vetlnk-cli`**: a command line (`vetlnk-java scan <url>`).
- **`vetlnk-mcp-server`**: a [Model Context Protocol](https://modelcontextprotocol.io)
  server over stdio, so an AI assistant can vet a link before it opens, fetches or
  recommends it.

The port tracks Python vetlnk **v0.5.0**. Parity is checked by tests: the Python
implementation is run over a fixed set of inputs, and the Java port must produce the
same outputs (see [Parity with the Python tool](#parity-with-the-python-tool)).

## What a scan does

A scan is read-only. It never downloads a whole file and never executes anything.

1. **Redirects.** Follows the redirect chain by hand, up to 15 hops, with loop detection.
   Each hop records the status, headers, timing, IPv4 address, ASN (via Team Cymru DNS)
   and the TLS certificate. Certificates are read without being trusted, so self-signed
   and mismatched ones can still be inspected. No response body is read.
2. **Reputation.**
   - Domain age via RDAP. Domains under 30 days old raise the risk.
   - Spamhaus DBL and SURBL lookups over plain DNS.
   - VirusTotal and urlscan.io, only when you supply API keys.
3. **Heuristics.** Punycode hosts, look-alike and one-character typosquat brand domains,
   suspicious TLDs, IP-literal hosts, long redirect chains, high-entropy paths,
   sensitive-sounding query parameters, and `user@host` disguises.
4. **File type.** If the final URL serves something other than a web page, the scan sends a
   `HEAD` and then a ranged `GET`, reading at most 256 bytes. The true type comes from magic
   bytes, not headers, so a "PDF" that is really a Windows executable gets flagged.
5. **Risk.** A weighted, explainable rating: `Clean`, `Low Risk`, `Suspicious`, `High Risk` or
   `Unknown`, with a plain-language reason for every point. `Unknown` means not enough data
   was gathered. It does not mean safe.

## Requirements

- JDK 21 or newer.
- Maven 3.9 or newer, to build.

## Build

```bash
mvn verify
```

This compiles the code, runs every test and builds these artifacts:

| Artifact | What it is |
|---|---|
| `vetlnk-mcp-server/target/vetlnk-mcp-server-0.1.0-all.jar` | Runnable MCP server (all dependencies included) |
| `vetlnk-cli/target/vetlnk-cli-0.1.0-all.jar` | Runnable CLI |
| `target/bom.json` | CycloneDX SBOM for the runtime dependencies |

Prebuilt jars, the SBOM and SHA-256 checksums are attached to each
[GitHub release](https://github.com/Arrowstorm-Technologies-LLC/vetlnk-mcp/releases).

## CLI

```bash
java -jar vetlnk-cli-0.1.0-all.jar scan https://example.com
java -jar vetlnk-cli-0.1.0-all.jar scan "https://a.example,https://b.example" --json report.json --markdown report.md
java -jar vetlnk-cli-0.1.0-all.jar scan --offline "paypa1-secure.tk/login?token=x"
```

- A URL with no scheme is treated as `https://`.
- `--json` and `--markdown` write the same report formats as the Python tool.
- `--offline` checks only the URL text. It makes no HTTP requests and no DNS lookups.

## MCP server

The server speaks MCP over stdio. It is built on the official
[MCP Java SDK](https://github.com/modelcontextprotocol/java-sdk) 2.2.0 and uses its
server API for protocol revision **2025-11-25** (and earlier). It does not implement the
SDK's separate server for the 2026-07-28 revision.

### Tools

| Tool | Network | What it returns |
|---|---|---|
| `vet_link` | Yes. Requests the link itself, plus DNS, RDAP and optional providers | Risk level and reasons, then the full report as JSON (same shape as the Python tool's `--json`) |
| `check_link_offline` | None | Risk level and reasons from URL-text heuristics only. A link with no textual red flags is `Unknown`, not `Clean` |
| `list_scanners` | None | The built-in checks and any loaded scanner plug-ins |

All three tools are annotated read-only and non-destructive. Bad arguments come back as tool
errors (`isError: true`) rather than protocol errors. A `vet_link` scan that runs past the
time limit is cut off, with a default of 120 seconds.

### Configuration

| Environment variable | Effect |
|---|---|
| `VT_API_KEY` | Enables the VirusTotal URL lookup |
| `URLSCAN_API_KEY` | Enables the urlscan.io prior-scan search |
| `VETLNK_MCP_SCAN_TIMEOUT_SECONDS` | Time limit for one `vet_link` call (default 120) |

Logs go to stderr. Stdout carries only JSON-RPC.

### Wiring it into an MCP client

Replace `/path/to/` with wherever you put the jar.

**Claude Code:**

```bash
claude mcp add vetlnk -- java -jar /path/to/vetlnk-mcp-server-0.1.0-all.jar
```

**Clients configured with an `mcpServers` JSON block** (for example Claude Desktop's
`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "vetlnk": {
      "command": "java",
      "args": ["-jar", "/path/to/vetlnk-mcp-server-0.1.0-all.jar"],
      "env": { "VT_API_KEY": "optional" }
    }
  }
}
```

**What has been tested.** Claude Code 2.1.330 was run against the packaged jar with
`claude -p --mcp-config` and called `check_link_offline` successfully. CI drives the jar
over real stdio with [`scripts/mcp_smoke.py`](scripts/mcp_smoke.py): handshake,
`tools/list`, two tool calls, and a clean exit when stdin closes. No other clients have
been tried.

## Architecture

```
vetlnk-core          (library, depends only on jackson-databind)
  model/             ScanResult, Hop, TlsInfo, DomainInfo, DnsblResult, HeuristicFinding, FileInfo, ...
  check/             RedirectTracker, TlsInspector, RdapDomainAge, Dnsbl, AsnLookup, DnsClient,
                     Heuristics, FileTypeProbe, RiskSynthesizer
  provider/          VirusTotal, UrlScan, EnhancedChecks (env-var keys)
  scan/              Scanner (the scan pipeline), VetlnkService (scan -> providers -> plugins -> risk)
  report/            Reports: JSON, Markdown and plain-text output
  spi/               ScannerPlugin, PluginInput, PluginRegistry (the extension point)
  util/              UrlParts (urlsplit), IpLiteral, RedirectUrls, Py, PyJson, HttpSupport
vetlnk-cli           picocli command line over VetlnkService
vetlnk-mcp-server    MCP SDK McpServer.sync + StdioServerTransportProvider; VetlnkTools holds the tools
```

Design notes:

- **Injected stages.** Each network stage is a function passed into `Scanner`, so tests can
  swap it out. Network tests run against a real local HTTP or TLS server, not mocks.
- **No full downloads.** HTTP bodies go through a capped `BodySubscriber`. Redirect hops read
  0 bytes, and the file probe reads at most 256 bytes even if the server ignores `Range`.
  Tests prove this with a server that tries to send about 800 MB.
- **Python-compatible parsing.** URL parsing, IP-literal checks, query parsing,
  percent-decoding, float formatting and JSON output reproduce Python's standard-library
  behavior. They do not use `java.net.URI` or `InetAddress`, which accept or reject different
  inputs and can trigger DNS lookups.

## Extension point: scanner plug-ins

`xyz.arrowstorm.vetlnk.core.spi.ScannerPlugin` is an extension point for adding scanners
later.

**This project ships no plug-ins and no integrations with other scanners.** With no plug-in
on the class path, results are identical to a scan without the mechanism, and a test checks
this.

A plug-in:

- runs after the built-in checks and before risk synthesis;
- receives a read-only snapshot of the scan (`PluginInput`);
- returns `HeuristicFinding`s, which are added to the heuristics and weighted by severity
  (`info`, `low`, `medium` or `high`) like the built-in ones.

If a plug-in throws, or returns an invalid finding, a scan note records it and the rest of
the scan still runs. Plug-ins run in-process with the server's permissions, so install only
ones you trust.

```java
public final class MyScanner implements ScannerPlugin {
    @Override public String id() { return "my-scanner"; }
    @Override public String description() { return "What it checks."; }
    @Override public List<HeuristicFinding> inspect(PluginInput input) {
        return List.of(); // or HeuristicFinding.hit("name", "plain-language reason", "medium")
    }
}
```

To register a plug-in:

1. List its class name in `META-INF/services/xyz.arrowstorm.vetlnk.core.spi.ScannerPlugin`
   inside its jar.
2. Start the server with the plug-in on the class path. `java -jar` ignores `-cp`, so name the
   main class explicitly:

```bash
java -cp vetlnk-mcp-server-0.1.0-all.jar:my-scanner.jar xyz.arrowstorm.vetlnk.mcp.VetlnkMcpServer
```

`list_scanners` shows what was loaded. This invocation was checked by hand with a throwaway
plug-in. The automated tests cover discovery, error isolation and severity validation.

## Parity with the Python tool

[`parity/generate_fixtures.py`](parity/generate_fixtures.py) imports the original Python
vetlnk and runs it over a fixed corpus. That corpus contains 77 URLs, including
malformed ones, IPv6 and odd hosts, non-ASCII text and tricky query strings, plus risk,
report, redirect and file-probe cases. The file probe and redirect cases run against httpx's
in-memory transport, so no network is touched. The script writes inputs and Python's outputs
to `vetlnk-core/src/test/resources/parity/`, and `ParityTest` replays every row through the
Java port.

Areas compared, and how strictly:

| Area | Comparison |
|---|---|
| `urlsplit` and hostname | Exact |
| IP-literal detection | Exact |
| All eight heuristics | Exact, including the detail text |
| Entropy | Within 1e-12 |
| `.2f` / `.0f` formatting | Exact |
| `parse_qsl`, `unquote` | Exact |
| Scheme normalization | Exact |
| Magic-byte signatures, declared file names | Exact |
| File probe | All fields, against a local HTTP server |
| Redirect `Location` resolution | Exact, against httpx |
| Risk level and reasons | Exact |
| JSON and Markdown reports | Byte-for-byte |

The CI `parity` job checks out the Python tool at tag `v0.5.0` and installs the pinned
versions in [`parity/requirements.txt`](parity/requirements.txt). It then regenerates the
fixtures and fails if they differ from the committed ones.

To regenerate locally, using a virtualenv with those requirements:

```bash
python parity/generate_fixtures.py --vetlnk-src /path/to/vetlnk/src \
  --out vetlnk-core/src/test/resources/parity
```

Parity covers what can be compared without the live internet. Live lookups (DNS, RDAP, TLS,
providers) are ported and unit-tested against local stand-ins, but their failure messages
come from different libraries and do not match the Python text.

## Differences from the Python tool

**Not ported:**

- Detonation (`-d` / `--detonate`) and its interactive prompt.
- `vetlnk config` (OS keychain storage, encrypted key export and import).
- The `--cache-iocs` SQLite cache.
- `--verbose`.

The MCP server has no detonation path at all.

**Behaves differently:**

- **Domain age.** Port-43 WHOIS is not implemented; domain age comes from RDAP only. When RDAP
  has no record for a host (for example `www.python.org`), the port retries its parent names
  (`python.org`). The Python tool gets the same effect from its WHOIS library. The
  error-entry text differs to match.
- **Provider keys.** These come only from `VT_API_KEY` and `URLSCAN_API_KEY`. The note shown
  when a key is missing says so.
- **Terminal output.** The CLI prints plain text with the same sections. Rich panels and
  tables are not reproduced.
- **Malformed final URL.** The Python tool can abort the whole scan here; the port records the
  problem and continues.
- **Error text.** Messages produced by network libraries differ: connection errors, DNS
  timeouts and HTTP failures.
- **Requests.** HTTP requests send a `vetlnk-java` User-Agent. The Java HTTP client does not
  ask for compressed responses.

## Limitations and security notes

- **Requests any URL it is given.** `vet_link` and the CLI make GET and HEAD requests to
  whatever URL they receive, and follow its redirects. That includes internal or private
  addresses. If an LLM is allowed to call `vet_link` on untrusted input, treat it like any
  URL-fetching tool. Only status lines, headers and at most 256 body bytes are read.
- **DNS blocklists.** Any A record answer counts as "listed", exactly as in the Python tool.
  Spamhaus answers queries arriving through some public resolvers with `127.255.255.x` error
  codes, so behind such a resolver a domain can look listed when it is not.
- **Ratings are signals, not verdicts.** Heuristics produce false positives and false
  negatives, and `Clean` is not a guarantee.
- **Gaps carried over from the Python tool.** ASN lookup is IPv4-only. TLS inspection always
  uses port 443.
- **No sandbox.** Nothing is executed, and there is no detonation.

## CI and supply chain

GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on every push
and pull request:

- **build:**
  - `mvn verify` on Temurin 21, running all tests.
  - The stdio smoke test against the packaged server jar.
  - Uploads the jars and the CycloneDX SBOM.
- **parity:** regenerates the fixtures from Python vetlnk v0.5.0 and requires an exact match.
- **dependency-scan:** [OSV-Scanner](https://google.github.io/osv-scanner/) checks the
  build's CycloneDX SBOM (the resolved Maven runtime dependencies) and the pinned Python
  parity-test dependencies against OSV.dev.

Pushing a `v*` tag runs [`.github/workflows/release.yml`](.github/workflows/release.yml),
which:

- builds and tests the tagged commit;
- runs the stdio smoke test again;
- publishes the jars, the SBOM and SHA-256 checksums as a GitHub release.

## License

MIT. See [LICENSE](LICENSE). Same license as the original vetlnk.
