package xyz.arrowstorm.vetlnk.mcp;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

/** Stand-in {@code gauntlet} executables (bash scripts) for the server tests. No container engine needed. */
final class FakeGauntletScripts {

    static final String WITH_FINDINGS = """
            {"meta": {"name": "sample", "target": "/x/sample", "mode": "source", "started": "2026-12-02 09:00:00",
              "duration": "0.5 min", "version": "0.2.0", "config": ""},
             "summary": {"critical": 1, "high": 0, "medium": 1, "low": 0, "info": 0},
             "accepted": 0, "complete": true, "failed_stages": [], "incomplete": [],
             "stages": [{"name": "trivy", "status": "ok", "findings": 1, "seconds": 3.0},
                        {"name": "semgrep", "status": "ok", "findings": 1, "seconds": 9.0},
                        {"name": "capa", "status": "skipped", "findings": 0, "seconds": 0}],
             "notes": [], "warnings": [],
             "findings": [
              {"tool": "trivy", "category": "dependency", "severity": "critical", "rule": "CVE-2020-14343",
               "title": "pyyaml 5.3: arbitrary code execution", "path": "requirements.txt", "line": null,
               "detail": "fixed in 5.4", "url": "", "accepted": "", "extra": {}, "fingerprint": "aaaa"},
              {"tool": "semgrep", "category": "code", "severity": "medium", "rule": "python.flask.debug",
               "title": "Flask debug mode enabled", "path": "app.py", "line": 24, "detail": "", "url": "",
               "accepted": "", "extra": {}, "fingerprint": "bbbb"}]}
            """;

    static final String INCOMPLETE = """
            {"meta": {"name": "sample", "target": "/x/sample", "mode": "source", "started": "2026-12-02 09:05:00",
              "duration": "0.2 min", "version": "0.2.0", "config": "/x/sample/.gauntlet.toml"},
             "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
             "accepted": 2, "complete": false, "failed_stages": ["sonar"],
             "incomplete": ["gitleaks: 1 file(s) over 20 MB not scanned"],
             "stages": [{"name": "sonar", "status": "failed", "findings": 0, "seconds": 1.0, "error": "server down"}],
             "notes": [], "warnings": [], "findings": []}
            """;

    private FakeGauntletScripts() {
    }

    static Path exiting(Path dir, String findingsJson, int code) throws IOException {
        String body = "";
        if (findingsJson != null) {
            Path fixture = dir.resolve("fixture-findings.json");
            Files.writeString(fixture, findingsJson);
            body = "cp '" + fixture + "' \"$out/findings.json\"\n";
        }
        return script(dir, body + "exit " + code + "\n");
    }

    static Path sleeping(Path dir, int seconds, String findingsJson) throws IOException {
        Path fixture = dir.resolve("fixture-findings.json");
        Files.writeString(fixture, findingsJson);
        return script(dir, "sleep " + seconds + " &\nwait\ncp '" + fixture + "' \"$out/findings.json\"\nexit 1\n");
    }

    static Path script(Path dir, String body) throws IOException {
        Path bin = Files.createDirectories(dir.resolve("bin"));
        Path exe = bin.resolve("gauntlet");
        Files.writeString(exe, """
                #!/usr/bin/env bash
                out=""
                prev=""
                for a in "$@"; do
                  if [ "$prev" = "--out" ]; then out="$a"; fi
                  prev="$a"
                done
                printf '%s\\n' "$@" > "$out/args.txt"
                echo "fake gauntlet scanning"
                """ + body);
        Files.setPosixFilePermissions(exe, PosixFilePermissions.fromString("rwx------"));
        return exe;
    }
}
