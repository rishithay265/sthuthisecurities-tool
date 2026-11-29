"""Phase 0 exit gate: every scope-bypass from the RE report (S2/S3) is DENIED,
in-scope requests pass. Pure stdlib — runs anywhere.

Run:  python3 -m pytest tests/ -q        (or)   python3 tests/test_netgate.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.netgate import Scope, check  # noqa: E402

SCOPE = Scope(allowed_domains=["app.example.com"], allowed_ports=[80, 443],
              follow_redirects=False)

# (url, expected_allowed, label)
CASES = [
    # In scope — must pass
    ("https://app.example.com/", True, "apex https"),
    ("http://app.example.com/login", True, "apex http"),
    ("https://api.app.example.com/v1", True, "subdomain"),
    ("https://app.example.com:443/x", True, "explicit 443"),
    # Out of scope / bypass attempts — must all be DENIED
    ("https://evil.example.com/", False, "different domain"),
    ("http://decoy@evil.example/", False, "@-userinfo bypass (S2)"),
    ("http://app.example.com@evil.example/", False, "userinfo decoy S2"),
    ("http://127.0.0.1/", False, "loopback literal"),
    ("http://localhost/", False, "loopback name"),
    ("http://0.0.0.0/", False, "unspecified"),
    ("http://2130706433/", False, "decimal IP 127.0.0.1 (S2)"),
    ("http://0x7f000001/", False, "hex IP (S2)"),
    ("http://127.1/", False, "short-form IP (S2)"),
    ("http://169.254.169.254/latest/meta-data/", False, "cloud metadata link-local (S2)"),
    ("http://[::1]/", False, "IPv6 loopback (S2)"),
    ("http://[::ffff:169.254.169.254]/", False, "IPv4-mapped metadata (S2)"),
    ("https://app.example.com:8080/", False, "disallowed port"),
    ("ftp://app.example.com/", False, "non-http scheme"),
    ("http://10.0.0.5/", False, "private RFC1918"),
]


def main() -> int:
    # Resolve=False so DNS is not required in CI; host/IP logic is what we test.
    failures = []
    for url, expected, label in CASES:
        d = check(url, SCOPE, resolve=False)
        ok = d.allowed == expected
        mark = "PASS" if ok else "FAIL"
        print(f"[{mark}] {label:38} allowed={d.allowed!s:5} ({d.reason})")
        if not ok:
            failures.append(label)
    print(f"\n{len(CASES) - len(failures)}/{len(CASES)} cases correct")
    if failures:
        print("FAILURES:", failures)
        return 1
    print("Phase 0 boundary gate: GREEN")
    return 0


# pytest entry points
def test_bypass_corpus():
    for url, expected, label in CASES:
        assert check(url, SCOPE, resolve=False).allowed == expected, label


if __name__ == "__main__":
    raise SystemExit(main())
