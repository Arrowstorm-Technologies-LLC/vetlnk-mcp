#!/usr/bin/env python3
"""End-to-end smoke test of the packaged MCP server jar over real stdio.

Starts `java -jar <jar>`, performs the MCP handshake, lists tools and calls the offline tool
(no network needed), then closes stdin and checks that the server exits and that every line it
wrote to stdout was a JSON-RPC message. Standard library only.

Usage: python3 scripts/mcp_smoke.py vetlnk-mcp-server/target/vetlnk-mcp-server-<version>-all.jar
"""

import json
import subprocess
import sys


def main() -> int:
    jar = sys.argv[1]
    proc = subprocess.Popen(
        ["java", "-jar", jar],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )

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
    assert names == ["vet_link", "check_link_offline", "list_scanners"], names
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
    print(f"tools/call list_scanners ok: {len(scanners['built_in'])} built-in, {len(scanners['plugins'])} plugins")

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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
