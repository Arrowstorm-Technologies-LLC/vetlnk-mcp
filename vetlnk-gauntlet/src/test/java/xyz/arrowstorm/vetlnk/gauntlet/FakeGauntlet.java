package xyz.arrowstorm.vetlnk.gauntlet;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * Writes stand-in {@code gauntlet} executables for tests: bash scripts that record their
 * arguments in {@code <out>/args.txt}, print a line, then do whatever the test asks (copy a
 * findings.json, exit with a code, or hang with a child process). No container engine needed.
 */
final class FakeGauntlet {

    /** findings.json of a complete 0.2.0 scan: one critical, one medium, and one accepted high finding. */
    static final String COMPLETE_WITH_FINDINGS = """
            {"meta": {"name": "sample", "target": "/x/sample", "mode": "source", "started": "2026-12-02 09:00:00",
              "duration": "0.5 min", "version": "0.2.0", "config": "", "deep": false},
             "summary": {"critical": 1, "high": 0, "medium": 1, "low": 0, "info": 0},
             "accepted": 1, "complete": true, "failed_stages": [], "incomplete": [],
             "stages": [{"name": "unpack", "status": "skipped", "findings": 0, "seconds": 0, "error": "not applicable"},
                        {"name": "trivy", "status": "ok", "findings": 1, "seconds": 3.0},
                        {"name": "semgrep", "status": "ok", "findings": 1, "seconds": 9.0},
                        {"name": "gitleaks", "status": "ok", "findings": 1, "seconds": 1.0}],
             "notes": [], "warnings": [],
             "findings": [
              {"tool": "trivy", "category": "dependency", "severity": "critical", "rule": "CVE-2020-14343",
               "title": "pyyaml 5.3: arbitrary code execution", "path": "requirements.txt", "line": null,
               "detail": "fixed in 5.4", "url": "https://avd.aquasec.com/nvd/cve-2020-14343", "accepted": "",
               "extra": {}, "fingerprint": "aaaa"},
              {"tool": "semgrep", "category": "code", "severity": "medium", "rule": "python.flask.debug",
               "title": "Flask debug mode enabled", "path": "app.py", "line": 24, "detail": "", "url": "",
               "accepted": "", "extra": {}, "fingerprint": "bbbb"},
              {"tool": "gitleaks", "category": "secret", "severity": "high", "rule": "generic-api-key",
               "title": "Generic API key", "path": "tests/fixture.env", "line": 1, "detail": "", "url": "",
               "accepted": "test fixture, not a real key", "extra": {}, "fingerprint": "cccc"}]}
            """;

    /** findings.json of a 0.2.0 scan with a failed stage and a coverage gap, and no findings. */
    static final String INCOMPLETE_CLEAN = """
            {"meta": {"name": "sample", "target": "/x/sample", "mode": "source", "started": "2026-12-02 09:05:00",
              "duration": "0.2 min", "version": "0.2.0", "config": "/x/sample/.gauntlet.toml", "deep": false},
             "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
             "accepted": 0, "complete": false, "failed_stages": ["sonar"],
             "incomplete": ["semgrep: 2 file(s) skipped (timeout)"],
             "stages": [{"name": "sonar", "status": "failed", "findings": 0, "seconds": 1.0, "error": "server down"},
                        {"name": "semgrep", "status": "ok", "findings": 0, "seconds": 9.0},
                        {"name": "clamav", "status": "skipped", "findings": 0, "seconds": 0}],
             "notes": [], "warnings": ["accept rule #1 matches everything"], "findings": []}
            """;

    /** findings.json written by gauntlet 0.1.x: no complete, failed_stages or incomplete fields. */
    static final String LEGACY_CLEAN = """
            {"meta": {"name": "old", "target": "/x/old", "mode": "source", "started": "2026-11-20 10:00:00",
              "duration": "1.0 min", "version": "0.1.1", "config": ""},
             "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}, "accepted": 0,
             "stages": [{"name": "semgrep", "status": "ok", "findings": 0, "seconds": 9.0}],
             "notes": [], "warnings": [], "findings": []}
            """;

    private FakeGauntlet() {
    }

    /** A fake that copies {@code findingsJson} (if not null) into the run directory and exits with {@code code}. */
    static Path exiting(Path dir, String findingsJson, int code) throws IOException {
        StringBuilder body = new StringBuilder();
        if (findingsJson != null) {
            Path fixture = dir.resolve("fixture-findings.json");
            Files.writeString(fixture, findingsJson);
            body.append("cp '").append(fixture).append("' \"$out/findings.json\"\n");
        } else {
            body.append("echo 'error: something went wrong' >&2\n");
        }
        body.append("exit ").append(code).append('\n');
        return script(dir, body.toString());
    }

    /** A fake that starts a long-lived child, records its pid in {@code <out>/child.pid}, and waits forever. */
    static Path hanging(Path dir) throws IOException {
        return script(dir, "sleep 600 &\necho $! > \"$out/child.pid\"\nwait\n");
    }

    /** A fake that sleeps {@code seconds}, then writes the complete findings fixture and exits 1. */
    static Path slow(Path dir, int seconds) throws IOException {
        Path fixture = dir.resolve("fixture-findings.json");
        Files.writeString(fixture, COMPLETE_WITH_FINDINGS);
        return script(dir, "sleep " + seconds + "\ncp '" + fixture + "' \"$out/findings.json\"\nexit 1\n");
    }

    static Path script(Path dir, String body) throws IOException {
        Path bin = dir.resolve("bin");
        Files.createDirectories(bin);
        Path exe = bin.resolve("gauntlet");
        String script = """
                #!/usr/bin/env bash
                # Stand-in for the gauntlet CLI, written by the vetlnk tests.
                out=""
                prev=""
                for a in "$@"; do
                  if [ "$prev" = "--out" ]; then out="$a"; fi
                  prev="$a"
                done
                printf '%s\\n' "$@" > "$out/args.txt"
                echo "fake gauntlet 0.2.0 scanning"
                """ + body;
        Files.writeString(exe, script);
        Files.setPosixFilePermissions(exe, PosixFilePermissions.fromString("rwx------"));
        return exe;
    }
}
