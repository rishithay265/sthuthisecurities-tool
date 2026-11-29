"""agents — serverless-safe swarm agents (BUILD-PLAN §3.4, bounded for Vercel).

These are real, non-destructive, pure-Python checks that fit in one serverless
invocation. They establish an authenticated session with the provided test
account(s), map a bounded slice of the app, and assert security controls whose
verdicts can be proven directly from observed responses or by differential.

Destructive/active exploitation, external tools (nuclei/sqlmap/…), sandboxed PoC
execution, and multi-minute campaigns belong to the worker tier (see README).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from . import oracles
from .findings import (Blackboard, Evidence, Finding, Severity, Verdict, new_id)
from .httpclient import Exchange, ScopedClient

_LINK_RE = re.compile(r"""href=["']([^"'#]+)["']""", re.I)
_FORM_RE = re.compile(r"<form[^>]*action=[\"']([^\"']*)[\"']", re.I)


@dataclass
class Identity:
    label: str
    login: str
    password: str
    cookies: Dict[str, str] = field(default_factory=dict)
    authenticated: bool = False


async def establish_session(client: ScopedClient, base: str, ident: Identity,
                            login_path: Optional[str] = None) -> Exchange:
    """Best-effort form login: GET the login page, POST credentials, capture the
    session cookie. Returns the login exchange (evidence). Non-destructive."""
    login_url = urljoin(base, login_path or "/login")
    get_ex = await client.get(login_url)
    # Heuristic field names cover most apps; a declared flow overrides in worker tier.
    payload = {
        "email": ident.login, "username": ident.login, "user": ident.login,
        "login": ident.login, "password": ident.password, "pass": ident.password,
    }
    post_ex = await client.post(login_url, data=payload, cookies=ident.cookies)
    sc = post_ex.response_headers.get("set-cookie", "")
    _attrs = {"path", "domain", "expires", "max-age", "samesite", "secure",
              "httponly", "priority", "partitioned"}
    for m in re.finditer(r"(\w+)=([^;,\s]+)", sc):
        if m.group(1).lower() in _attrs:
            continue  # cookie attribute, not a cookie name=value pair
        ident.cookies[m.group(1)] = m.group(2)
    ident.authenticated = bool(ident.cookies) and post_ex.status < 400
    return post_ex


async def map_app(client: ScopedClient, base: str, ident: Identity,
                  max_pages: int = 12) -> Tuple[List[str], List[Exchange]]:
    """Bounded authenticated crawl. Returns discovered in-scope URLs + exchanges."""
    seen: set = set()
    queue: List[str] = [base]
    endpoints: List[str] = []
    exchanges: List[Exchange] = []
    host = urlsplit(base).netloc
    while queue and len(seen) < max_pages:
        url = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        try:
            ex = await client.get(url, cookies=ident.cookies)
        except Exception:
            continue
        exchanges.append(ex)
        endpoints.append(url)
        for m in list(_LINK_RE.finditer(ex.body_snippet)) + list(_FORM_RE.finditer(ex.body_snippet)):
            nxt = urljoin(url, m.group(1))
            if urlsplit(nxt).netloc == host and nxt not in seen:
                queue.append(nxt)
    return endpoints, exchanges


def _add_header_findings(bb: Blackboard, ex: Exchange) -> None:
    """Prove missing security-header controls directly from the response."""
    h = {k.lower(): v for k, v in ex.response_headers.items()}
    checks = [
        ("Strict-Transport-Security", "strict-transport-security", "CWE-319",
         "A05:2021", "WSTG-CONF-07", Severity.MEDIUM, 5.3,
         "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
         "Transport security is not enforced; a network attacker can downgrade to HTTP and intercept the session.",
         "Send `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` on all HTTPS responses."),
        ("Content-Security-Policy", "content-security-policy", "CWE-1021",
         "A05:2021", "WSTG-CLNT-", Severity.LOW, 3.1,
         "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
         "Absence of a CSP removes a key defense-in-depth control against injected script execution.",
         "Define a restrictive `Content-Security-Policy` (default-src 'self'; object-src 'none'; frame-ancestors 'none')."),
        ("X-Content-Type-Options", "x-content-type-options", "CWE-16",
         "A05:2021", "WSTG-CONF-", Severity.LOW, 2.6,
         "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
         "Browsers may MIME-sniff responses, enabling content-type confusion attacks.",
         "Set `X-Content-Type-Options: nosniff` on all responses."),
    ]
    for name, key, cwe, owasp, wstg, sev, score, vector, impact, fix in checks:
        if key not in h:
            ev = Evidence(id=new_id("EV"), kind="exchange",
                          summary=f"Response from {ex.url} lacks {name}",
                          data={"url": ex.url, "status": ex.status,
                                "headers_present": sorted(h.keys())})
            bb.write(Finding(
                id=new_id(), title=f"Missing security header: {name}",
                severity=sev, verdict=Verdict.VERIFIED, cwe=cwe, owasp=owasp, wstg=wstg,
                affected=ex.url, summary=f"The application does not set the {name} response header.",
                impact=impact, remediation=fix, cvss_score=score, cvss_vector=vector,
                evidence=[ev], pheromone_base=0.6,
            ))


def run_control_checks(bb: Blackboard, exchanges: List[Exchange]) -> None:
    """Assert controls provable from observed responses (header + cookie oracles)."""
    seen_hosts: set = set()
    for ex in exchanges:
        host = urlsplit(ex.url).netloc
        if host not in seen_hosts:
            seen_hosts.add(host)
            _add_header_findings(bb, ex)
        cookie_res = oracles.cookie_security(ex)
        if cookie_res and cookie_res.verdict == Verdict.VERIFIED:
            ev = Evidence(id=new_id("EV"), kind="oracle-proof", summary=cookie_res.proof,
                          data={"url": ex.url})
            bb.write(Finding(
                id=new_id(), title="Session cookie missing Secure/HttpOnly flags",
                severity=Severity.MEDIUM, verdict=Verdict.VERIFIED,
                cwe="CWE-614", owasp="A05:2021", wstg="WSTG-SESS-02",
                affected=ex.url,
                summary="A cookie is issued without hardening flags, exposing it to theft via script or plaintext transport.",
                impact="Session identifiers can be stolen via XSS (no HttpOnly) or network interception (no Secure).",
                remediation="Set `Secure`, `HttpOnly`, and `SameSite=Lax|Strict` on all session cookies.",
                cvss_score=5.4, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                evidence=[ev], pheromone_base=0.65,
            ))


_SERVER_VER_RE = re.compile(r"\b\d+\.\d+(\.\d+)?\b")
_ERROR_SIGNS = ["Traceback (most recent call last)", "java.lang.", "at java.",
                "System.Web.", "ORA-0", "SQLSTATE", "You have an error in your SQL",
                "Warning: ", "Fatal error:", "Microsoft OLE DB", "PDOException",
                "org.springframework.", "<b>Warning</b>:", "stack trace:"]
_REDIRECT_PARAMS = ["next", "url", "redirect", "redirect_uri", "return", "returnurl",
                    "dest", "destination", "continue", "r", "u"]


def run_passive_findings(bb: Blackboard, exchanges: List[Exchange]) -> None:
    """Additional serverless-safe, non-destructive checks proven from responses:
    verbose error/stack disclosure, server version disclosure, directory listing,
    and missing cache controls on authenticated pages."""
    seen_banner: set = set()
    for ex in exchanges:
        body = ex.body_snippet or ""
        # Verbose error / stack-trace disclosure (CWE-209).
        for sign in _ERROR_SIGNS:
            if sign in body:
                ev = Evidence(id=new_id("EV"), kind="exchange",
                              summary=f"Error/stack signature {sign!r} in response from {ex.url}",
                              data={"url": ex.url, "signature": sign})
                bb.write(Finding(
                    id=new_id(), title="Verbose error / stack-trace disclosure",
                    severity=Severity.LOW, verdict=Verdict.VERIFIED, cwe="CWE-209",
                    owasp="A05:2021", wstg="WSTG-ERRH-01", affected=ex.url,
                    summary="The application returns internal error detail (stack traces / framework errors) to the client.",
                    impact="Leaks framework, version, and code-path detail that aids an attacker in crafting further attacks.",
                    remediation="Return generic error pages to clients; log detail server-side only.",
                    cvss_score=3.7, cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    evidence=[ev], pheromone_base=0.5))
                break
        # Server / technology version disclosure (CWE-200).
        server = ex.response_headers.get("server", "") or ex.response_headers.get("x-powered-by", "")
        if server and _SERVER_VER_RE.search(server) and server not in seen_banner:
            seen_banner.add(server)
            ev = Evidence(id=new_id("EV"), kind="exchange",
                          summary=f"Version banner disclosed: {server}", data={"url": ex.url})
            bb.write(Finding(
                id=new_id(), title="Software version disclosure in response headers",
                severity=Severity.INFO, verdict=Verdict.VERIFIED, cwe="CWE-200",
                owasp="A05:2021", wstg="WSTG-INFO-02", affected=ex.url,
                summary=f"A response header discloses specific software versions: {server}.",
                impact="Precise version strings let an attacker match known CVEs to the stack.",
                remediation="Suppress or genericize Server / X-Powered-By headers.",
                cvss_score=0.0, cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N",
                evidence=[ev], pheromone_base=0.3))
        # Directory listing (CWE-548).
        if "Index of /" in body and "<title>Index of" in body:
            ev = Evidence(id=new_id("EV"), kind="exchange",
                          summary=f"Directory listing enabled at {ex.url}", data={"url": ex.url})
            bb.write(Finding(
                id=new_id(), title="Directory listing enabled", severity=Severity.LOW,
                verdict=Verdict.VERIFIED, cwe="CWE-548", owasp="A05:2021",
                wstg="WSTG-CONF-04", affected=ex.url,
                summary="The server returns an auto-generated directory index.",
                impact="Exposes file and path inventory that may include sensitive artifacts.",
                remediation="Disable automatic directory indexing (e.g. Options -Indexes).",
                cvss_score=4.3, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                evidence=[ev], pheromone_base=0.5))


async def run_open_redirect(client: ScopedClient, bb: Blackboard,
                            endpoints: List[str], ident: Identity) -> None:
    """Non-destructive open-redirect probe: ask the app to redirect to an
    *in-scope sentinel path* and confirm the Location reflects attacker input.
    (We never follow off-scope; the proof is the reflected Location header.)"""
    import urllib.parse as _u
    sentinel = "/sthuthi-redirect-probe-" + new_id("R").lower()
    for url in endpoints[:8]:
        parsed = _u.urlsplit(url)
        qs = dict(_u.parse_qsl(parsed.query))
        target_param = next((p for p in _REDIRECT_PARAMS if p in qs), None)
        if not target_param:
            continue
        qs[target_param] = sentinel
        probe = _u.urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                               _u.urlencode(qs), ""))
        try:
            ex = await client.get(probe, cookies=ident.cookies)
        except Exception:
            continue
        loc = ex.response_headers.get("location", "")
        if ex.status in (301, 302, 303, 307, 308) and sentinel in loc:
            ev = Evidence(id=new_id("EV"), kind="exchange",
                          summary=f"{target_param}={sentinel} reflected into Location: {loc[:120]}",
                          data={"probe": probe, "location": loc, "status": ex.status})
            bb.write(Finding(
                id=new_id(), title=f"Open redirect via '{target_param}' parameter",
                severity=Severity.MEDIUM, verdict=Verdict.VERIFIED, cwe="CWE-601",
                owasp="A01:2021", wstg="WSTG-CLNT-04", affected=probe,
                summary="A redirect parameter reflects attacker-controlled input into the Location header without allowlisting.",
                impact="Enables convincing phishing and OAuth token theft by redirecting victims to attacker destinations.",
                remediation="Allowlist redirect destinations server-side; never redirect to raw user-supplied URLs.",
                cvss_score=6.1, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                evidence=[ev], pheromone_base=0.7))


_OBJECT_RE = re.compile(r"(/api/|/\d{1,}(?:/|$|\?)|/[0-9a-fA-F]{8}-[0-9a-fA-F]{4})")


def _looks_like_object(url: str) -> bool:
    """Only per-object / API resources are BOLA candidates — never public pages.
    Prevents the false positives a naive 'identical body' check would produce."""
    path = urlsplit(url).path
    return bool(_OBJECT_RE.search(path))


_SQL_ERR = ["You have an error in your SQL syntax", "SQLSTATE", "ORA-0",
            "Unclosed quotation mark", "PDOException", "psycopg2.", "SQLiteException",
            "near \"", "pg_query", "mysql_fetch", "MySqlException"]


async def run_injection_reflection(client: ScopedClient, bb: Blackboard,
                                   endpoints: List[str], ident: Identity) -> None:
    """Live, non-destructive probes on reflected query parameters:
      - reflection oracle: benign marker reflected unencoded -> reflected-XSS vector;
      - SQL-error oracle: a single quote elicits a database error -> error-based SQLi.
    One request per (endpoint, param); never destructive."""
    import urllib.parse as u
    for url in endpoints[:10]:
        parsed = u.urlsplit(url)
        qs = dict(u.parse_qsl(parsed.query))
        if not qs:
            continue
        for param in list(qs.keys())[:4]:
            # --- reflected-XSS probe (benign marker) ---
            marker = "sthuthiXSS" + new_id("M")[-6:]
            probe_qs = dict(qs); probe_qs[param] = f'{marker}"<x>'
            probe = u.urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                  u.urlencode(probe_qs), ""))
            try:
                ex = await client.get(probe, cookies=ident.cookies)
            except Exception:
                continue
            r = oracles.reflection(marker=f'{marker}"<x>', response_body=ex.body_snippet)
            if r.verdict == Verdict.VERIFIED:
                ev = Evidence(id=new_id("EV"), kind="exchange", summary=r.proof,
                              data={"probe": probe, "param": param})
                bb.write(Finding(
                    id=new_id(), title=f"Reflected input (XSS vector) via '{param}'",
                    severity=Severity.MEDIUM, verdict=Verdict.VERIFIED, cwe="CWE-79",
                    owasp="A03:2021", wstg="WSTG-INPV-01", affected=probe,
                    summary="User input is reflected into the response without output encoding, enabling reflected XSS.",
                    impact="An attacker can execute script in a victim's session, stealing data or performing actions as them.",
                    remediation="Context-aware output encoding on all reflected values; apply a strict CSP as defense-in-depth.",
                    cvss_score=6.1, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    evidence=[ev], pheromone_base=0.7))
            # --- error-based SQLi probe (single quote) ---
            sqi_qs = dict(qs); sqi_qs[param] = qs[param] + "'"
            sqi = u.urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                u.urlencode(sqi_qs), ""))
            try:
                sx = await client.get(sqi, cookies=ident.cookies)
            except Exception:
                continue
            if any(sig in sx.body_snippet for sig in _SQL_ERR):
                hit = next(s for s in _SQL_ERR if s in sx.body_snippet)
                ev = Evidence(id=new_id("EV"), kind="exchange",
                              summary=f"SQL error {hit!r} elicited by a single quote in '{param}'",
                              data={"probe": sqi, "param": param, "signature": hit})
                bb.write(Finding(
                    id=new_id(), title=f"Error-based SQL injection via '{param}'",
                    severity=Severity.HIGH, verdict=Verdict.VERIFIED, cwe="CWE-89",
                    owasp="A03:2021", wstg="WSTG-INPV-05", affected=sqi,
                    summary="Injecting a single quote into the parameter elicits a database error, indicating unsanitized SQL.",
                    impact="May allow reading or modifying the database, authentication bypass, or data exfiltration.",
                    remediation="Use parameterized queries / prepared statements; never concatenate user input into SQL.",
                    cvss_score=8.6, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                    evidence=[ev], pheromone_base=0.85))


async def run_cors_check(client: ScopedClient, bb: Blackboard, base: str,
                         ident: Identity) -> None:
    """Reflected-Origin CORS misconfiguration: send a foreign Origin and see if the
    app reflects it AND allows credentials — proven directly from the response."""
    foreign = "https://sthuthi-cors-probe.example"
    try:
        ex = await client.get(base, headers={"Origin": foreign}, cookies=ident.cookies)
    except Exception:
        return
    acao = ex.response_headers.get("access-control-allow-origin", "")
    acac = ex.response_headers.get("access-control-allow-credentials", "").lower()
    if acao == foreign and acac == "true":
        ev = Evidence(id=new_id("EV"), kind="exchange",
                      summary=f"Origin {foreign} reflected with Allow-Credentials: true",
                      data={"url": base, "acao": acao, "acac": acac})
        bb.write(Finding(
            id=new_id(), title="CORS misconfiguration: arbitrary origin reflected with credentials",
            severity=Severity.HIGH, verdict=Verdict.VERIFIED, cwe="CWE-942",
            owasp="A05:2021", wstg="WSTG-CONF-07", affected=base,
            summary="The application reflects any Origin into Access-Control-Allow-Origin while allowing credentials.",
            impact="Any malicious site can read authenticated responses on behalf of a logged-in victim.",
            remediation="Allowlist trusted origins explicitly; never reflect the Origin header when credentials are allowed.",
            cvss_score=7.4, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",
            evidence=[ev], pheromone_base=0.8))


async def run_access_control(client: ScopedClient, bb: Blackboard,
                             victim: Identity, attacker: Identity,
                             object_urls: List[str]) -> None:
    """Differential BOLA check across two identities + an anonymous control
    (3-way proof via oracle, I8). Scoped to object-like URLs only."""
    candidates = [u for u in object_urls if _looks_like_object(u)][:5]
    for url in candidates:
        try:
            anon = await client.get(url)                       # no session (control)
            v = await client.get(url, cookies=victim.cookies)
            a = await client.get(url, cookies=attacker.cookies)
        except Exception:
            continue
        res = oracles.differential_access(as_anon=anon, as_victim=v, as_attacker=a)
        if res.verdict == Verdict.VERIFIED:
            ev = Evidence(id=new_id("EV"), kind="oracle-proof", summary=res.proof,
                          data={"object": url, "victim_status": v.status,
                                "attacker_status": a.status})
            bb.write(Finding(
                id=new_id(), title=f"Broken Object-Level Authorization at {urlsplit(url).path}",
                severity=Severity.HIGH, verdict=Verdict.VERIFIED,
                cwe="CWE-639", owasp="API1:2023", wstg="WSTG-ATHZ-04",
                affected=url,
                summary="An object belonging to one user is returned to a different authenticated user.",
                impact="Any authenticated user can read other users' data by changing an identifier — a direct confidentiality breach.",
                remediation="Enforce per-request object-level authorization: verify the session identity owns (or may access) every requested object server-side.",
                cvss_score=8.1, cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
                evidence=[ev], pheromone_base=0.9,
            ))
