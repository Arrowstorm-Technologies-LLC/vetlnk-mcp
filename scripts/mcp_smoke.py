#!/usr/bin/env python3
"""End-to-end smoke test of the packaged MCP server jar over real stdio.

Starts `java -jar <jar>`, performs the MCP handshake, lists tools, calls the offline tool (no
network needed), runs `gauntlet_scan` on a small scratch folder and lists it with
`gauntlet_runs`, then closes stdin and checks that the server exits and that every line it wrote
to stdout was a JSON-RPC message. A second server is started with Gauntlet missing, to check
that the Gauntlet tools fail with a clear message while the link tools keep working.

By default the Gauntlet tools drive a stand-in `gauntlet` script written to a temporary
directory, so no container engine is needed. With SMOKE_REAL_GAUNTLET=1 they drive the real
`gauntlet` on PATH instead (needs gauntlet 0.2.0+ set up with podman or docker). Standard
library only.

Usage: python3 scripts/mcp_smoke.py vetlnk-mcp-server/target/vetlnk-mcp-server-<version>-all.jar
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FAKE_GAUNTLET = """#!/usr/bin/env python3
# Stand-in for the gauntlet CLI, written by scripts/mcp_smoke.py.
import json, sys
args = sys.argv[1:]
out = args[args.index("--out") + 1]
finding = {"tool": "semgrep", "category": "code", "severity": "low", "rule": "smoke.rule",
           "title": "smoke finding", "path": "app.py", "line": 1, "detail": "", "url": "",
           "accepted": "", "extra": {}, "fingerprint": "0000"}
doc = {"meta": {"name": "smoke-sample", "target": args[1], "mode": "source", "started": "2026-01-01 00:00:00",
                "duration": "0.0 min", "version": "0.2.0", "config": ""},
       "summary": {"critical": 0, "high": 0, "medium": 0, "low": 1, "info": 0}, "accepted": 0,
       "complete": True, "failed_stages": [], "incomplete": [],
       "stages": [{"name": "semgrep", "status": "ok", "findings": 1, "seconds": 0.1}],
       "notes": [], "warnings": [], "findings": [finding]}
open(out + "/findings.json", "w").write(json.dumps(doc))
print("fake gauntlet: 1 finding")
"""


def start(jar, env):
    return subprocess.Popen(
        ["java", "-jar", jar],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        env=env,
    )


def main() -> int:
    jar = sys.argv[1]
    real = os.environ.get("SMOKE_REAL_GAUNTLET") == "1"
    work = Path(tempfile.mkdtemp(prefix="vetlnk-smoke-"))
    try:
        return run(jar, real, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def run(jar, real, work) -> int:
    sample = work / "smoke-sample"
    sample.mkdir()
    (sample / "app.py").write_text("print('hello')\n")
    env = dict(os.environ)
    if real:
        if shutil.which("gauntlet") is None:
            raise SystemExit("SMOKE_REAL_GAUNTLET=1 but gauntlet is not on PATH")
        env.pop("VETLNK_GAUNTLET_BIN", None)
    else:
        fake = work / "bin" / "gauntlet"
        fake.parent.mkdir()
        fake.write_text(FAKE_GAUNTLET)
        fake.chmod(0o700)
        env["VETLNK_GAUNTLET_BIN"] = str(fake)
    env["VETLNK_GAUNTLET_RUNS_DIR"] = str(work / "runs")
    proc = start(jar, env)

    def send(message):
        proc.stdin.write(json.dumps(message) + "\n")
        proc.stdin.flush()

    def receive(expected_id):
        while True:
            line = proc.stdout.readline()
            if not line:
                raise SystemExit(f"server closed stdout before answering id {expected_id}: "
                                 f"{proc.stderr.read()}")
            message = json.loads(line)  # fails loudly if anything but JSON reaches stdout
            if message.get("id") == expected_id:
                return message

    send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
          "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                     "clientInfo": {"name": "smoke", "version": "0"}}})
    init = receive(1)["result"]
    assert init["serverInfo"]["name"] == "vetlnk-mcp", init
    print(f"initialize ok: {init['serverInfo']['name']} {init['serverInfo']['version']}, "
          f"protocol {init['protocolVersion']}")
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = [t["name"] for t in receive(2)["result"]["tools"]]
    assert names == ["vet_link", "check_link_offline", "list_scanners", "gauntlet_scan", "gauntlet_runs"], names
    print(f"tools/list ok: {', '.join(names)}")

    send({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
          "params": {"name": "check_link_offline", "arguments": {"url": "https://paypa1-secure.tk/login?token=x"}}})
    result = receive(3)["result"]
    assert not result["isError"], result
    summary = result["content"][0]["text"]
    report = json.loads(result["content"][1]["text"])
    assert report["risk_level"] == "Low Risk", report["risk_level"]
    print("tools/call check_link_offline ok: " + summary.splitlines()[0])

    send({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "list_scanners", "arguments": {}}})
    scanners = json.loads(receive(4)["result"]["content"][0]["text"])
    assert scanners["external"][0]["id"] == "gauntlet" and scanners["external"][0]["available"], scanners
    print(f"tools/call list_scanners ok: {len(scanners['built_in'])} built-in, {len(scanners['plugins'])} plugins, "
          f"gauntlet available")

    send({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
          "params": {"name": "gauntlet_scan", "arguments": {"path": str(sample), "timeout_seconds": 900}}})
    result = receive(5)["result"]
    summary = result["content"][0]["text"]
    assert not result["isError"], summary
    scan = json.loads(result["content"][1]["text"])
    assert scan["status"] == "exited" and isinstance(scan["complete"], bool), scan
    if not real:
        assert scan["complete"] and scan["exit_code"] == 0 and scan["risk_level"] == "Low Risk", scan
    print(f"tools/call gauntlet_scan ok: complete={scan['complete']}, exit {scan['exit_code']}, "
          f"{scan['risk_level']}, {scan['open_findings']} open finding(s) ({'real' if real else 'stand-in'} gauntlet)")

    send({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
          "params": {"name": "gauntlet_runs", "arguments": {"limit": 5}}})
    result = receive(6)["result"]
    assert not result["isError"], result
    runs = json.loads(result["content"][1]["text"])["runs"]
    assert runs and runs[0]["run_dir"] == scan["run_dir"], runs
    print(f"tools/call gauntlet_runs ok: newest run is the scan above")

    proc.stdin.close()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise SystemExit("server did not exit after stdin closed")
    leftover = proc.stdout.read()
    for line in leftover.splitlines():
        if line.strip():
            json.loads(line)
    print(f"server exited with code {proc.returncode} after stdin closed")

    check_without_gauntlet(jar, work)
    return 0


def check_without_gauntlet(jar, work):
    env = dict(os.environ)
    env["VETLNK_GAUNTLET_BIN"] = str(work / "no-such-gauntlet")
    env["VETLNK_GAUNTLET_RUNS_DIR"] = str(work / "runs")
    proc = start(jar, env)
    lines = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "gauntlet_scan", "arguments": {"path": str(work)}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "check_link_offline", "arguments": {"url": "https://paypa1-secure.tk/login?token=x"}}},
    ]
    for m in lines:
        proc.stdin.write(json.dumps(m) + "\n")
    proc.stdin.flush()
    replies = {}
    while len(replies) < 3:
        line = proc.stdout.readline()
        if not line:
            raise SystemExit(f"server without gauntlet closed stdout early: {proc.stderr.read()}")
        message = json.loads(line)
        if "id" in message:
            replies[message["id"]] = message
    proc.stdin.close()
    proc.wait(timeout=15)
    missing = replies[2]["result"]
    assert missing["isError"] and "not installed" in missing["content"][0]["text"], missing
    assert not replies[3]["result"]["isError"], replies[3]
    print("without gauntlet: gauntlet_scan reports it is not installed; check_link_offline still works")


if __name__ == "__main__":
    raise SystemExit(main())
