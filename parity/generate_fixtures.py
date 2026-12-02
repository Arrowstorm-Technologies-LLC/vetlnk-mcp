#!/usr/bin/env python3
"""Generate parity fixtures from the original Python vetlnk.

Runs the Python implementation's pure functions (and its file probe / redirect resolution
against an in-memory httpx transport, so no network is touched) over a fixed corpus of inputs,
and writes the inputs together with Python's outputs as JSON. The Java test suite
(ParityTest in vetlnk-core) replays the same inputs through the Java port and requires
identical results.

Usage:
    python3 parity/generate_fixtures.py --vetlnk-src PATH/TO/vetlnk/src \
        --out vetlnk-core/src/test/resources/parity

Requires httpx, dnspython, python-whois, rich and cryptography (vetlnk's own runtime
dependencies), and must not modify the vetlnk checkout it reads from.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path


def _load_vetlnk(src: str):
    os.environ.setdefault("VETLNK_CONFIG_DIR", tempfile.mkdtemp(prefix="vetlnk-parity-"))
    sys.dont_write_bytecode = True
    sys.path.insert(0, src)
    import httpx  # noqa: F401

    from vetlnk import filetype, heuristics, models, report, risk, scanner

    return filetype, heuristics, models, report, risk, scanner


URLS = [
    "https://example.com/",
    "https://example.com/about",
    "http://8.8.8.8/path",
    "https://xn--pypal-4ve.com/login",
    "https://paypa1-secure.tk/",
    "https://paypal.com/",
    "https://freebies.zip/",
    "https://example.com/reset?token=abc123&next=/account",
    "https://real-bank.com@evil.example/phish",
    "https://example.com/a8x2kZ9pQmR7vT3nL5cW1eY6uI0oP4sD8fG2hJ6kM9nB3vC7x",
    "HTTPS://WWW.Example.COM:8443/Path",
    "https://my_host.example.com/x",
    "http://[::1]:8080/admin",
    "http://[fe80::1%25eth0]/",
    "http://[::ffff:192.168.0.1]/",
    "http://[1.2.3.4]/",
    "http://[v1.fe]/",
    "http://[vx.fe]/",
    "http://[::1/",
    "http://::1]/",
    "http://x[::1]/",
    "http://[::1]x/",
    "http://010.0.0.1/",
    "http://256.1.1.1/",
    "http://1.2.3/",
    "http://0.0.0.0/",
    "http://user:pass@host.example.com:99/p",
    "https://a@b@c.example/",
    "https://example.com/path with spaces?q=a b",
    "  https://leading-space.example/",
    "https://tab\tnew\nline.example/x",
    "example.com",
    "example.com/path?q=1",
    "ftp://files.example/readme.txt",
    "mailto:someone@example.com",
    "//protocol-relative.example/x",
    "https://exa℀mple.com/",
    "https://bücher.example/",
    "https://раураl.com/",
    "https://g00gle.com/",
    "https://gooogle.com/",
    "https://microsft-login.com/",
    "https://secure-paypal.com/",
    "https://paypal-login-verify-account.com/",
    "https://amazon.co.uk/",
    "https://appleid.apple.com/",
    "https://dhl-tracking.top/",
    "https://irs-gov.click/refund",
    "https://steamcommunity.com/",
    "https://discordapp.com/",
    "https://disc0rd.gift/",
    "https://localhost/",
    "https://example.com./",
    "https://.example.com/",
    "https://example/",
    "https://example.com/?token=",
    "https://example.com/?token",
    "https://example.com/?Token=1&TOKEN=2&url=x&url=y&a=1",
    "https://example.com/?%74oken=1&re%64irect=2",
    "https://example.com/?next+=1&+login=2",
    "https://example.com/?a=1;token=2",
    "https://example.com/#token=abc",
    "https://example.com/?q=%E2%80%AE&otp=1",
    "https://example.com/?q=%ZZ&session=%",
    "https://example.com/" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tV9wX1yZ",
    "https://example.com/" + "abcdefghijklmnopqrstu",
    "https://example.com/" + "éèêëāăąćĉċčďđēĕėęěĝğġ",
    "https://example.com/\U0001F600\U0001F601\U0001F602\U0001F603\U0001F604\U0001F605\U0001F606\U0001F607\U0001F608\U0001F609\U0001F60A",
    "https://xn--80ak6aa92e.com/",
    "https://sub.xn--80ak6aa92e.com/",
    "javascript:alert(1)",
    "data:text/html,hello",
    "https://",
    "",
    "https://example.com:notaport/",
    "https://EXAMPLE.zip",
    "https://evil.example/redirect?url=https://paypal.com&continue=1",
]

IP_TEXTS = [
    "8.8.8.8", "0.0.0.0", "255.255.255.255", "256.0.0.1", "01.2.3.4", "1.2.3", "1.2.3.4.5",
    "1.2.3.04", "1..2.3", " 1.2.3.4", "1.2.3.4 ", "::", "::1", "1::", ":1", "1:", "1:2:3:4:5:6:7:8",
    "1:2:3:4:5:6:7:8:9", "1::2::3", "::ffff:1.2.3.4", "::ffff:1.2.3.400", "fe80::1%eth0",
    "fe80::1%", "fe80::1%a%b", "12345::", "g::1", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8",
    "1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:7:1.2.3.4", "localhost", "", "1.2.3.4/24", "::1/128",
    "١.2.3.4", "0000:0000:0000:0000:0000:0000:0000:0001", "00000::1",
]

ENTROPY_TEXTS = [
    "", "a", "aaaa", "ab", "abc", "/about", "/reset" + "token=abc123&next=/account",
    "/a8x2kZ9pQmR7vT3nL5cW1eY6uI0oP4sD8fG2hJ6kM9nB3vC7x", "\U0001F600\U0001F601", "éé",
]

FLOATS = [0.0, 0.5, 1.5, 2.5, 0.125, 0.375, 2.675, 1.005, 12.3, 12.5, 13.5, 99.999, 4.2049999,
          1e-7, 123456.789, 1e22, -0.4, -0.5, 4.205, 4.215, 4.225]

QUERIES = ["", "a=1", "a=1&b=2", "a=&b=2", "a&b=2", "&&a=1&&", "a=1=2", "a+b=c+d", "%61=%62",
           "a=%E2%80%AE", "a=%ZZ", "a=%", "a=%e2%80", "a=1;b=2", "=1", "é=1&%C3%A9=2"]

HEURISTIC_HOP_CASES = [
    {"final_url": "https://example.com/5", "hop_urls": [f"https://example.com/{i}" for i in range(6)]},
    {"final_url": "https://example.com/4", "hop_urls": [f"https://example.com/{i}" for i in range(5)]},
    {"final_url": "https://example.com/b", "hop_urls": ["https://example.com/a", "https://example.com/b"]},
    {"final_url": "https://example.com/", "hop_urls": []},
]

SIGNATURE_HEX = [
    "4d5a90000300", "7f454c46020101", "255044462d312e34", "504b0304", "504b0506", "526172211a0700",
    "377abcaf271c", "1f8b08", "d0cf11e0a1b11ae1", "89504e470d0a1a0a", "ffd8ffe0", "474946383761",
    "474946383961", "2521505321", "2321", "cafebabe", "feedface", "feedfacf", "cffaedfe", "4d",
    "", "00000000", "3c68746d6c3e", "504b03", "25504446",
]

DISPOSITIONS = [
    ("http://h.example/download", 'attachment; filename="report.pdf"'),
    ("http://h.example/download", "attachment; filename=report.pdf;"),
    ("http://h.example/download", "attachment; filename=\"%E2%80%AEfdp.exe\""),
    ("http://h.example/download", "attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf"),
    ("http://h.example/download", 'attachment; filename=""'),
    ("http://h.example/files/invoice%20Q3.pdf", ""),
    ("http://h.example/files/", ""),
    ("http://h.example", ""),
    ("http://h.example/a/b/c.tar.gz?x=1", "inline"),
    ("http://h.example/a/b/setup.exe#frag", None),
]

PROBE_SCENARIOS = [
    {"name": "pe_disguised_as_pdf", "path": "/invoice.pdf", "head_headers": {"content-type": "application/pdf"},
     "get_status": 206, "get_headers": {"content-type": "application/pdf"}, "body_hex": "4d5a90000300000004000000ffff0000"},
    {"name": "real_pdf", "path": "/report.pdf", "head_headers": {"content-type": "application/pdf"},
     "get_status": 206, "get_headers": {"content-type": "application/pdf"}, "body_hex": "255044462d312e340a000000"},
    {"name": "html_page", "path": "/", "head_headers": {"content-type": "text/html; charset=utf-8"},
     "get_status": 200, "get_headers": {"content-type": "text/html"}, "body_hex": "3c68746d6c3e"},
    {"name": "plain_text_shebang_not_probed", "path": "/install.sh", "head_headers": {"content-type": "text/plain"},
     "get_status": 200, "get_headers": {"content-type": "text/plain"}, "body_hex": "23212f62696e2f73680a"},
    {"name": "unrecognized_binary", "path": "/data.bin", "head_headers": {"content-type": "application/octet-stream"},
     "get_status": 206, "get_headers": {"content-type": "application/octet-stream"}, "body_hex": "01020304" * 10},
    {"name": "exe_named_exe", "path": "/setup.exe", "head_headers": {"content-type": "application/octet-stream"},
     "get_status": 200, "get_headers": {"content-type": "application/octet-stream"}, "body_hex": "4d5a" + "00" * 62},
    {"name": "elf_named_jpg", "path": "/cat.JPG", "head_headers": {},
     "get_status": 206, "get_headers": {}, "body_hex": "7f454c46" + "00" * 20},
    {"name": "zip_named_docx", "path": "/letter.docx", "head_headers": {"content-type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
     "get_status": 206, "get_headers": {}, "body_hex": "504b0304" + "00" * 20},
    {"name": "png_named_zip", "path": "/archive.zip", "head_headers": {"content-type": "application/zip"},
     "get_status": 206, "get_headers": {}, "body_hex": "89504e470d0a1a0a" + "00" * 8},
    {"name": "gif_named_gif", "path": "/a.gif", "head_headers": {"content-type": "image/gif"},
     "get_status": 206, "get_headers": {}, "body_hex": "474946383961" + "00" * 8},
    {"name": "get_404", "path": "/missing.pdf", "head_headers": {"content-type": "application/pdf"},
     "get_status": 404, "get_headers": {}, "body_hex": "4d5a"},
    {"name": "empty_body", "path": "/empty.pdf", "head_headers": {"content-type": "application/pdf"},
     "get_status": 200, "get_headers": {}, "body_hex": ""},
    {"name": "disposition_overrides_path", "path": "/download?id=7", "head_headers": {"content-type": "application/octet-stream"},
     "get_status": 206, "get_headers": {"content-disposition": "attachment; filename=\"invoice.pdf\""}, "body_hex": "4d5a" + "00" * 30},
    {"name": "rtl_override_name", "path": "/%E2%80%AEfdp.exe", "head_headers": {},
     "get_status": 206, "get_headers": {}, "body_hex": "4d5a" + "00" * 30},
    {"name": "head_length_kept", "path": "/big.zip", "head_headers": {"content-type": "application/zip", "content-length": "123456"},
     "get_status": 206, "get_headers": {}, "body_hex": "504b0304" + "00" * 30},
    {"name": "shebang_txt", "path": "/notes.txt", "head_headers": {"content-type": "application/x-sh"},
     "get_status": 200, "get_headers": {}, "body_hex": "2321" + "2f62696e2f7368" + "0a"},
    {"name": "macho_named_mp4", "path": "/clip.mp4", "head_headers": {"content-type": "video/mp4"},
     "get_status": 206, "get_headers": {}, "body_hex": "cffaedfe" + "00" * 12},
    {"name": "ole_named_xls", "path": "/sheet.xls", "head_headers": {"content-type": "application/vnd.ms-excel"},
     "get_status": 206, "get_headers": {}, "body_hex": "d0cf11e0a1b11ae1" + "00" * 8},
]

REDIRECT_CASES = [
    ("http://a.com", "b"), ("http://a.com/x/y", "../z"), ("http://a.com/x/y", "//b.com/p"),
    ("http://a.com/x", "https://B.COM:443/Q?x=1"), ("http://a.com/x#frag", "/n"),
    ("http://a.com/x", "https:/nohost"), ("http://a.com:80/x", "/y"), ("http://a.com/x", "/a b"),
    ("http://a.com/x", "?q=1"), ("http://a.com/x", "http://b.com"), ("http://a.com/x", "HTTP://C.com/%7e"),
    ("https://a.com/x", "http://[::1]:8080/p"), ("http://a.com/x", "g;x?y#s"),
    ("http://a.com/b/c/d;p?q", "../../../g"), ("http://a.com/x", "#f"), ("http://a.com/b/c/d;p?q", "./g/."),
    ("http://a.com/b/c/d;p?q", "g/../h"), ("https://a.com:8443/x", "/y"), ("http://a.com/x", "https://b.com:8443"),
    ("http://a.com/x?old=1", ""), ("http://a.com/x", "/p?q=a b&c=<d>"), ("http://a.com/x", "http://b.com/a/./b/../c"),
]


def _hop(models, url):
    return models.Hop(url=url, status_code=200, headers={}, elapsed_ms=10.0)


def _scan_result_from_dict(models, d):
    def opt(cls, value):
        return cls(**value) if value is not None else None

    hops = []
    for h in d.get("hops", []):
        h = dict(h)
        h["tls"] = opt(models.TLSInfo, h.get("tls"))
        hops.append(models.Hop(**h))
    result = models.ScanResult(input_url=d["input_url"])
    result.hops = hops
    result.final_url = d.get("final_url")
    result.domain_info = opt(models.DomainInfo, d.get("domain_info"))
    result.dnsbl_results = [models.DnsblResult(**x) for x in d.get("dnsbl_results", [])]
    result.heuristics = [models.HeuristicFinding(**x) for x in d.get("heuristics", [])]
    result.file_info = opt(models.FileInfo, d.get("file_info"))
    result.provider_verdicts = [models.ProviderVerdict(**x) for x in d.get("provider_verdicts", [])]
    result.detonation = opt(models.DetonationResult, d.get("detonation"))
    if "risk_level" in d:
        result.risk_level = models.RiskLevel(d["risk_level"])
    result.risk_reasons = list(d.get("risk_reasons", []))
    result.scan_errors = list(d.get("scan_errors", []))
    return result


def _hop_dict(url, status=200, elapsed=10.0, **extra):
    d = {"url": url, "status_code": status, "headers": {}, "elapsed_ms": elapsed, "ip": None, "asn": None,
         "asn_org": None, "tls": None, "error": None}
    d.update(extra)
    return d


def _tls(**kw):
    d = {"issuer": "CN=Test CA", "subject": "CN=host.example", "not_before": "2026-01-01T00:00:00+00:00",
         "not_after": "2027-01-01T00:00:00+00:00", "age_days": 300, "self_signed": False, "san_mismatch": False,
         "error": None}
    d.update(kw)
    return d


def _finding(name, triggered, detail="", severity="info"):
    return {"name": name, "triggered": triggered, "detail": detail, "severity": severity}


def _file(**kw):
    d = {"declared_filename": "invoice.pdf", "declared_content_type": "application/pdf", "content_length": 51200,
         "true_type": "Windows PE executable (.exe/.dll/.scr/.com)", "true_type_source": "magic-bytes",
         "type_mismatch": True, "risk_note": "This is a Windows executable.", "hosting_domain": "evil.example"}
    d.update(kw)
    return d


def _verdict(provider, available=True, **kw):
    d = {"provider": provider, "available": available, "malicious": None, "suspicious": None, "harmless": None,
         "total_engines": None, "permalink": None, "screenshot_url": None, "note": None, "error": None}
    d.update(kw)
    return d


def _base(url="https://example.com/", **kw):
    d = {"input_url": url, "hops": [_hop_dict(url)], "final_url": url, "domain_info": None, "dnsbl_results": [],
         "heuristics": [], "file_info": None, "provider_verdicts": [], "detonation": None,
         "risk_level": "Unknown", "risk_reasons": [], "scan_errors": []}
    d.update(kw)
    return d


RISK_CASES = [
    {"input_url": "https://example.com/", "hops": [], "final_url": None, "domain_info": None, "dnsbl_results": [],
     "heuristics": [], "file_info": None, "provider_verdicts": [], "detonation": None, "risk_level": "Unknown",
     "risk_reasons": [], "scan_errors": []},
    _base(domain_info={"domain": "example.com", "registered_on": "2000-01-01", "age_days": 9000, "registrar": None, "error": None},
          dnsbl_results=[{"list_name": "Spamhaus DBL", "listed": False, "detail": None, "error": None}]),
    _base(dnsbl_results=[{"list_name": "Spamhaus DBL", "listed": True, "detail": "127.0.1.4", "error": None}]),
    _base(dnsbl_results=[{"list_name": "SURBL", "listed": True, "detail": None, "error": None}]),
    _base(domain_info={"domain": "example.com", "registered_on": "2026-07-10", "age_days": 2, "registrar": None, "error": None}),
    _base(domain_info={"domain": "example.com", "registered_on": "2026-07-10", "age_days": 7, "registrar": None, "error": None}),
    _base(domain_info={"domain": "example.com", "registered_on": "2026-07-10", "age_days": 29, "registrar": None, "error": None}),
    _base(domain_info={"domain": "example.com", "registered_on": None, "age_days": None, "registrar": None, "error": "failed"}),
    _base(file_info=_file()),
    _base(file_info=_file(type_mismatch=False, declared_filename="setup.exe")),
    _base(file_info=_file(type_mismatch=False, true_type="PDF document")),
    _base(file_info=_file(declared_filename=None, true_type=None)),
    _base(heuristics=[_finding("ip_literal_url", True, "raw IP", "medium"), _finding("suspicious_tld", True, "bad tld", "low")]),
    _base(heuristics=[_finding("x", True, "weird severity", "critical"), _finding("y", False, "not triggered", "high")]),
    _base(hops=[_hop_dict("https://example.com/", tls=_tls(self_signed=True, san_mismatch=True, age_days=1))]),
    _base(hops=[_hop_dict("https://example.com/", tls=_tls(age_days=None, error="handshake failed"))]),
    _base(hops=[_hop_dict("https://down.example/", status=None, error="boom")]),
    _base(hops=[_hop_dict("https://down.example/", status=None, error="")]),
    _base(provider_verdicts=[_verdict("VirusTotal", malicious=3, total_engines=90)]),
    _base(provider_verdicts=[_verdict("VirusTotal", malicious=12, total_engines=0)]),
    _base(provider_verdicts=[_verdict("VirusTotal", malicious=0, suspicious=2)]),
    _base(provider_verdicts=[_verdict("urlscan.io", malicious=1)]),
    _base(provider_verdicts=[_verdict("VirusTotal", available=False, note="no key")], hops=[]),
    _base(detonation={"attempted": True, "backend": "virustotal", "verdict": "Malicious per sandbox", "details": {}, "refused_reason": None}),
    _base(detonation={"attempted": True, "backend": "docker-static", "verdict": "no static rule matches", "details": {"size_bytes": 10}, "refused_reason": None}),
    _base(hops=[], heuristics=[_finding("brand_lookalike", True, "looks like paypal", "medium")]),
    _base(heuristics=[_finding("a", True, "h1", "high"), _finding("b", True, "h2", "high"), _finding("c", True, "m", "medium")]),
]

REPORT_CASES = [
    [_base(hops=[_hop_dict("https://example.com/", elapsed=12.3, ip="203.0.113.5")],
           domain_info={"domain": "example.com", "registered_on": "2000-01-01", "age_days": 9000, "registrar": None, "error": None},
           dnsbl_results=[{"list_name": "Spamhaus DBL", "listed": False, "detail": None, "error": None}],
           risk_level="Clean", risk_reasons=["No notable risk signals detected."])],
    [_base(url="http://short.example/a",
           hops=[_hop_dict("http://short.example/a", status=302, elapsed=0.0001, ip="198.51.100.7", asn="AS64500",
                           asn_org="EXAMPLE-NET", headers={"location": "https://final.example/b"}),
                 _hop_dict("https://final.example/b", elapsed=123456.789, tls=_tls(san_mismatch=True))],
           final_url="https://final.example/b", file_info=_file(declared_filename="résumé.pdf"),
           provider_verdicts=[_verdict("VirusTotal", available=False, note="No key — skipped")],
           detonation={"attempted": True, "backend": None, "verdict": None, "details": {"k": [1, 2.5, None, True]},
                       "refused_reason": "Docker not available"},
           risk_level="High Risk", risk_reasons=["Declared file — mismatch", "tab\there \"quoted\" back\\slash"],
           scan_errors=["no scheme in 'x' — assuming https://", "\U0001F600 emoji note"]),
     _base(url="https://down.example/", hops=[_hop_dict("https://down.example/", status=None, elapsed=2.5, error="boom")],
           domain_info={"domain": "down.example", "registered_on": None, "age_days": None, "registrar": None, "error": "nope"},
           risk_level="Unknown", risk_reasons=[])],
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--vetlnk-src", required=True, help="path to the vetlnk checkout's src directory")
    parser.add_argument("--out", required=True, help="output directory for fixture JSON files")
    args = parser.parse_args()

    filetype, heuristics, models, report, risk, scanner = _load_vetlnk(args.vetlnk_src)
    import httpx
    from urllib.parse import parse_qsl, unquote, urlsplit

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    def dump(name, payload):
        (out / f"{name}.json").write_text(json.dumps(payload, indent=2, ensure_ascii=True) + "\n")

    # urlsplit + hostname
    split_rows = []
    for url in URLS:
        try:
            parts = urlsplit(url)
            split_rows.append({"url": url, "error": False, "scheme": parts.scheme, "netloc": parts.netloc,
                               "path": parts.path, "query": parts.query, "fragment": parts.fragment,
                               "hostname": parts.hostname})
        except ValueError:
            split_rows.append({"url": url, "error": True})
    dump("urlsplit", split_rows)

    import ipaddress

    def is_ip(text):
        try:
            ipaddress.ip_address(text)
            return True
        except ValueError:
            return False

    dump("ip_literal", [{"text": t, "is_ip": is_ip(t)} for t in IP_TEXTS])

    heur_rows = []
    for url in URLS:
        try:
            findings = heuristics.run_heuristics(url, [_hop(models, url)])
            heur_rows.append({"final_url": url, "hop_urls": [url], "error": False,
                              "findings": [asdict(f) for f in findings]})
        except ValueError:
            heur_rows.append({"final_url": url, "hop_urls": [url], "error": True})
    for case in HEURISTIC_HOP_CASES:
        findings = heuristics.run_heuristics(case["final_url"], [_hop(models, u) for u in case["hop_urls"]])
        heur_rows.append({**case, "error": False, "findings": [asdict(f) for f in findings]})
    dump("heuristics", heur_rows)

    dump("entropy", [{"text": t, "entropy": heuristics._shannon_entropy(t)} for t in ENTROPY_TEXTS])
    dump("format_fixed", [{"value": v, "f2": f"{v:.2f}", "f0": f"{v:.0f}"} for v in FLOATS])
    dump("parse_qsl", [{"query": q, "pairs": [list(p) for p in parse_qsl(q)]} for q in QUERIES])
    dump("unquote", [{"text": q, "result": unquote(q)} for q in QUERIES])

    norm_rows = []
    for url in URLS:
        normalized, note = scanner._normalize_url(url)
        norm_rows.append({"url": url, "normalized": normalized, "note": note})
    dump("normalize", norm_rows)

    sig_rows = []
    for hex_text in SIGNATURE_HEX:
        match = filetype._match_signature(bytes.fromhex(hex_text))
        sig_rows.append({"hex": hex_text, "label": match[0] if match else None, "note": match[1] if match else None})
    dump("signatures", sig_rows)

    disp_rows = []
    for url, disposition in DISPOSITIONS:
        headers = httpx.Headers({"content-disposition": disposition} if disposition is not None else {})
        disp_rows.append({"url": url, "content_disposition": disposition,
                          "filename": filetype._declared_filename(url, headers)})
    dump("declared_filename", disp_rows)

    probe_rows = []
    for scenario in PROBE_SCENARIOS:
        def handler(request, scenario=scenario):
            if request.method == "HEAD":
                return httpx.Response(200, headers=scenario["head_headers"], stream=httpx.ByteStream(b""))
            body = bytes.fromhex(scenario["body_hex"])
            headers = dict(scenario["get_headers"])
            headers["content-length"] = str(len(body))
            return httpx.Response(scenario["get_status"], headers=headers, stream=httpx.ByteStream(body))

        url = "http://127.0.0.1" + scenario["path"]
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            info = filetype.probe_file(url, client=client)
        probe_rows.append({**scenario, "result": asdict(info) if info else None})
    dump("probe", probe_rows)

    redirect_rows = []
    for base, location in REDIRECT_CASES:
        def redirect_handler(request, location=location):
            return httpx.Response(302, headers={"Location": location})

        with httpx.Client(transport=httpx.MockTransport(redirect_handler), follow_redirects=False) as client:
            response = client.get(base)
            nxt = str(response.next_request.url) if response.next_request else None
        redirect_rows.append({"base": base, "location": location, "next": nxt})
    dump("redirects", redirect_rows)

    risk_rows = []
    for case in RISK_CASES:
        result = _scan_result_from_dict(models, case)
        risk.synthesize_risk(result)
        risk_rows.append({"input": case, "risk_level": result.risk_level.value, "risk_reasons": result.risk_reasons})
    dump("risk", risk_rows)

    report_rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for case in REPORT_CASES:
            results = [_scan_result_from_dict(models, d) for d in case]
            json_path = Path(tmp) / "r.json"
            md_path = Path(tmp) / "r.md"
            report.write_json(results, str(json_path))
            report.write_markdown(results, str(md_path))
            report_rows.append({"input": case, "json": json_path.read_text(), "markdown": md_path.read_text()})
    dump("report", report_rows)

    print(f"wrote parity fixtures to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
