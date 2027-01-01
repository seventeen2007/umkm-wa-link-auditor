#!/usr/bin/env python3
"""UMKM WA Link Auditor - audit Indonesian UMKM websites for common bugs.

Checks local HTML files or live URLs for:
  * WhatsApp links written with a leading 0 (wa.me/08...) instead of 62
  * Spaces / dashes / non-digit characters inside WhatsApp numbers
  * WhatsApp numbers with an implausible length
  * Dead links: href="#", empty href="", javascript:void(0)
  * Leftover template text (Lorem ipsum, Alice Ann, first.last@email.com,
    [Alamat Lengkap], "Homepage baru", ...)
  * Optional MX record verification for every email found (Cloudflare DoH)

Outputs a terminal summary plus standalone HTML and JSON reports.

Bahasa Indonesia: alat audit website UMKM untuk menemukan tombol WhatsApp
rusak, tautan mati, dan teks template yang tertinggal.

Author: Alfin Nafiis Nasrullah - https://github.com/seventeen2007
License: MIT
"""
from __future__ import annotations

import argparse
import datetime as _dt
import html
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from typing import Callable, Iterable

__version__ = "1.0.0"

USER_AGENT = "umkm-wa-link-auditor/%s (+https://github.com/seventeen2007)" % __version__
DOH_URL = "https://cloudflare-dns.com/dns-query"

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

# Placeholder / leftover template strings frequently found on UMKM sites.
PLACEHOLDERS: list[tuple[str, str, str]] = [
    (r"lorem\s+ipsum", "lorem_ipsum", "Teks dummy 'Lorem ipsum' masih tertinggal"),
    (r"\balice\s+ann\b", "template_name", "Nama contoh template 'Alice Ann' masih tertinggal"),
    (r"\bjohn\s+doe\b", "template_name", "Nama contoh template 'John Doe' masih tertinggal"),
    (r"first\.last@email\.com", "template_email", "Email contoh 'first.last@email.com' masih tertinggal"),
    (r"\[(?:alamat(?:\s+lengkap)?|nama\s+perusahaan|nomor\s+(?:telepon|hp|whatsapp)|your\s+address)\]",
     "bracket_placeholder", "Placeholder dalam kurung siku (mis. [Alamat Lengkap]) masih tertinggal"),
    (r"\bhomepage\s+baru\b", "default_page_title", "Label default 'Homepage baru' masih tertinggal"),
    (r"\b(?:your\s+company\s+name|nama\s+perusahaan\s+anda)\b", "template_company",
     "Nama perusahaan contoh template masih tertinggal"),
    (r"\b(?:insert|add)\s+(?:your\s+)?(?:text|title)\s+here\b", "template_text",
     "Teks contoh template masih tertinggal"),
]

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
WA_HOSTS = ("wa.me", "api.whatsapp.com", "web.whatsapp.com", "whatsapp.com", "chat.whatsapp.com")


@dataclass
class Finding:
    severity: str
    code: str
    message: str
    element: str = ""
    value: str = ""
    line: int = 0
    suggestion: str = ""


@dataclass
class Link:
    tag: str
    href: str
    text: str
    line: int
    attrs: dict = field(default_factory=dict)


class _Collector(HTMLParser):
    """Collect links, visible text and attribute values from HTML."""

    SKIP_TEXT_TAGS = {"script", "style", "noscript", "template"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self.text_chunks: list[tuple[int, str]] = []
        self.attr_values: list[tuple[int, str, str]] = []
        self._stack: list[int] = []  # indexes into self.links for open <a>
        self._skip_depth = 0

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v if v is not None else "") for k, v in attrs}
        line = self.getpos()[0]
        if tag in self.SKIP_TEXT_TAGS:
            self._skip_depth += 1
        for key in ("href", "placeholder", "value", "alt", "title", "content", "action"):
            if key in a and a[key]:
                self.attr_values.append((line, key, a[key]))
        if "href" in a or tag == "a" or (tag == "button" and "onclick" in a):
            link = Link(tag=tag, href=a.get("href", ""), text="", line=line, attrs=a)
            self.links.append(link)
            if tag == "a":
                self._stack.append(len(self.links) - 1)
        elif tag == "button":
            link = Link(tag=tag, href="", text="", line=line, attrs=a)
            # Buttons without href are fine unless they are links; record only if type is not submit.
            if a.get("data-href") is not None:
                link.href = a["data-href"]
                self.links.append(link)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag in self.SKIP_TEXT_TAGS:
            self._skip_depth -= 1

    def handle_endtag(self, tag):
        if tag in self.SKIP_TEXT_TAGS and self._skip_depth:
            self._skip_depth -= 1
        if tag == "a" and self._stack:
            self._stack.pop()

    def handle_data(self, data):
        if self._skip_depth:
            return
        line = self.getpos()[0]
        if data.strip():
            self.text_chunks.append((line, data))
        if self._stack:
            self.links[self._stack[-1]].text += data


def _is_whatsapp(href: str) -> bool:
    h = href.strip().lower()
    if h.startswith("whatsapp:"):
        return True
    try:
        host = urllib.parse.urlparse(h if "://" in h else "https://" + h.lstrip("/")).hostname or ""
    except ValueError:
        return False
    return any(host == w or host.endswith("." + w) for w in WA_HOSTS)


def extract_wa_number(href: str) -> str | None:
    """Return the raw phone part of a WhatsApp link, URL-decoded, or None."""
    raw = html.unescape(href.strip())
    decoded = urllib.parse.unquote(raw)
    low = decoded.lower()
    if "chat.whatsapp.com" in low:
        return None  # group invite, no phone number
    m = re.search(r"[?&]phone=([^&#]*)", decoded, re.I)
    if m:
        return m.group(1)
    m = re.search(r"wa\.me/([^?#]*)", decoded, re.I)
    if m:
        return m.group(1)
    m = re.search(r"whatsapp:(?://)?send/?\?(.*)$", decoded, re.I)
    if m:
        q = urllib.parse.parse_qs(m.group(1))
        return q.get("phone", [""])[0]
    return None


def normalize_wa(number: str) -> str:
    digits = re.sub(r"\D", "", number)
    if digits.startswith("0"):
        digits = "62" + digits[1:]
    elif digits.startswith("8"):
        digits = "62" + digits
    return digits


def check_whatsapp_link(link: Link) -> list[Finding]:
    out: list[Finding] = []
    number = extract_wa_number(link.href)
    if number is None:
        return out
    label = (link.text or link.attrs.get("aria-label", "") or link.attrs.get("title", "")).strip()
    element = f"<{link.tag}> {label[:40]}".strip()
    shown = number.strip()
    if shown == "":
        out.append(Finding("high", "wa_missing_number", "Tautan WhatsApp tanpa nomor tujuan",
                           element, link.href, link.line, "Isi nomor format 62xxxxxxxxxx"))
        return out
    cleaned = shown.lstrip("+")
    if re.search(r"\s", cleaned):
        out.append(Finding("high", "wa_space_in_number",
                           "Nomor WhatsApp mengandung spasi sehingga tautan bisa gagal dibuka",
                           element, link.href, link.line,
                           f"Ganti dengan https://wa.me/{normalize_wa(shown)}"))
    bad = re.sub(r"[\d\s]", "", cleaned)
    if bad:
        out.append(Finding("high", "wa_nondigit_in_number",
                           f"Nomor WhatsApp mengandung karakter non-digit: '{bad}'",
                           element, link.href, link.line,
                           f"Gunakan hanya digit: https://wa.me/{normalize_wa(shown)}"))
    digits = re.sub(r"\D", "", shown)
    if digits.startswith("0"):
        out.append(Finding("high", "wa_leading_zero",
                           "Nomor WhatsApp diawali 0 (format lokal); wa.me membutuhkan kode negara 62",
                           element, link.href, link.line,
                           f"Ganti dengan https://wa.me/{normalize_wa(shown)}"))
    elif digits and not digits.startswith("62") and not shown.strip().startswith("+"):
        out.append(Finding("medium", "wa_missing_country_code",
                           "Nomor WhatsApp tidak memakai kode negara 62",
                           element, link.href, link.line,
                           f"Ganti dengan https://wa.me/{normalize_wa(shown)}"))
    norm = normalize_wa(shown)
    if digits and not (10 <= len(norm) <= 15):
        out.append(Finding("medium", "wa_bad_length",
                           f"Panjang nomor WhatsApp tidak wajar ({len(norm)} digit setelah normalisasi)",
                           element, link.href, link.line, "Periksa kembali nomor tujuan"))
    return out


def check_dead_link(link: Link) -> list[Finding]:
    href = html.unescape(link.href).strip()
    label = " ".join((link.text or "").split())[:40]
    if not label:
        label = (link.attrs.get("aria-label") or link.attrs.get("title") or "").strip()[:40]
        if not label and link.tag == "a":
            label = "(ikon/tanpa teks)"
    element = f"<{link.tag}> {label}".strip()
    low = href.lower()
    if "href" not in link.attrs and link.tag == "a":
        return [Finding("medium", "dead_link_missing_href", "Elemen <a> tanpa atribut href",
                        element, "", link.line, "Isi href dengan tujuan yang benar")]
    if href == "":
        return [Finding("medium", "dead_link_empty", "Tautan/tombol dengan href kosong",
                        element, link.href, link.line, "Isi href atau hapus elemen")]
    if href == "#" or re.fullmatch(r"#!?", href):
        return [Finding("medium", "dead_link_hash", "Tautan/tombol/ikon mengarah ke '#' (tidak ke mana pun)",
                        element, link.href, link.line, "Arahkan ke halaman atau kontak yang benar")]
    if low.startswith("javascript:"):
        return [Finding("low", "dead_link_javascript", "Tautan memakai javascript: sehingga tidak berfungsi tanpa skrip",
                        element, link.href, link.line, "Gunakan URL asli sebagai fallback")]
    return []


def find_placeholders(collector: _Collector) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()
    sources: Iterable[tuple[int, str]] = list(collector.text_chunks) + [
        (ln, val) for ln, _k, val in collector.attr_values
    ]
    for line, chunk in sources:
        for pattern, code, msg in PLACEHOLDERS:
            for m in re.finditer(pattern, chunk, re.I):
                key = (code, line, m.group(0).lower())
                if key in seen:
                    continue
                seen.add(key)
                snippet = " ".join(chunk.split())
                if len(snippet) > 90:
                    start = max(0, m.start() - 30)
                    snippet = "..." + snippet[start:start + 90] + "..."
                out.append(Finding("medium", code, msg, "teks halaman", snippet, line,
                                   "Ganti dengan konten asli bisnis"))
    return out


def find_emails(collector: _Collector, raw_html: str) -> list[str]:
    found: set[str] = set()
    for _ln, chunk in collector.text_chunks:
        found.update(EMAIL_RE.findall(chunk))
    for _ln, _k, val in collector.attr_values:
        v = urllib.parse.unquote(html.unescape(val))
        if v.lower().startswith("mailto:"):
            v = v[7:].split("?")[0]
        found.update(EMAIL_RE.findall(v))
    cleaned = set()
    for e in found:
        e = e.strip(".").lower()
        if e.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg")):
            continue
        cleaned.add(e)
    return sorted(cleaned)


def check_mx_doh(domain: str, timeout: float = 8.0) -> dict:
    """Look up MX records through Cloudflare DNS-over-HTTPS (JSON API)."""
    url = DOH_URL + "?" + urllib.parse.urlencode({"name": domain, "type": "MX"})
    req = urllib.request.Request(url, headers={"accept": "application/dns-json", "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return {"domain": domain, "status": "error", "mx": [], "detail": str(exc)}
    status = data.get("Status")
    answers = [a.get("data", "") for a in data.get("Answer", []) if a.get("type") == 15]
    if status == 3:
        return {"domain": domain, "status": "nxdomain", "mx": [], "detail": "Domain tidak ditemukan"}
    if answers:
        return {"domain": domain, "status": "ok", "mx": answers, "detail": ""}
    return {"domain": domain, "status": "no_mx", "mx": [], "detail": "Tidak ada MX record"}


def audit_html(content: str, source: str = "<html>", check_mx: bool = False,
               mx_lookup: Callable[[str], dict] | None = None) -> dict:
    collector = _Collector()
    collector.feed(content)
    collector.close()
    findings: list[Finding] = []
    wa_links = 0
    for link in collector.links:
        if link.href and _is_whatsapp(link.href):
            wa_links += 1
            findings.extend(check_whatsapp_link(link))
            continue
        findings.extend(check_dead_link(link))
    findings.extend(find_placeholders(collector))

    emails = find_emails(collector, content)
    mx_results: list[dict] = []
    if check_mx:
        lookup = mx_lookup or check_mx_doh
        for domain in sorted({e.split("@", 1)[1] for e in emails}):
            res = lookup(domain)
            res["emails"] = [e for e in emails if e.split("@", 1)[1] == domain]
            mx_results.append(res)
            if res["status"] in ("nxdomain", "no_mx"):
                findings.append(Finding("high", "email_domain_no_mx",
                                        f"Domain email '{domain}' tidak memiliki MX record; email kemungkinan gagal terkirim",
                                        "email", ", ".join(res["emails"]), 0,
                                        "Konfirmasi alamat email yang benar"))

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.line))
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "tool": "umkm-wa-link-auditor",
        "version": __version__,
        "source": source,
        "audited_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "stats": {
            "links_total": len(collector.links),
            "whatsapp_links": wa_links,
            "emails_found": len(emails),
            "findings_total": len(findings),
            "by_severity": counts,
        },
        "emails": emails,
        "mx": mx_results,
        "findings": [asdict(f) for f in findings],
    }


def load_source(target: str, timeout: float = 15.0) -> tuple[str, str]:
    if re.match(r"^https?://", target, re.I):
        req = urllib.request.Request(target, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            charset = resp.headers.get_content_charset() or "utf-8"
            return raw.decode(charset, errors="replace"), resp.geturl()
    with open(target, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read(), os.path.abspath(target)


SEVERITY_LABEL = {"high": "TINGGI", "medium": "SEDANG", "low": "RENDAH"}


def render_terminal(report: dict, color: bool = False) -> str:
    colors = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[36m"}
    reset = "\033[0m" if color else ""
    lines = []
    s = report["stats"]
    lines.append("=" * 68)
    lines.append(f"UMKM WA Link Auditor v{report['version']}")
    lines.append(f"Sumber / Source : {report['source']}")
    lines.append(f"Waktu / Time    : {report['audited_at']}")
    lines.append("-" * 68)
    lines.append(f"Tautan diperiksa : {s['links_total']}  |  Tautan WhatsApp: {s['whatsapp_links']}  |  Email: {s['emails_found']}")
    lines.append(f"Temuan           : {s['findings_total']}  (tinggi {s['by_severity']['high']}, "
                 f"sedang {s['by_severity']['medium']}, rendah {s['by_severity']['low']})")
    lines.append("-" * 68)
    if not report["findings"]:
        lines.append("Tidak ada masalah ditemukan. / No issues found.")
    for i, f in enumerate(report["findings"], 1):
        c = colors.get(f["severity"], "") if color else ""
        loc = f"baris {f['line']}" if f["line"] else "-"
        lines.append(f"{i:>2}. [{c}{SEVERITY_LABEL.get(f['severity'], f['severity'])}{reset}] {f['code']} ({loc})")
        lines.append(f"    {f['message']}")
        if f["element"]:
            lines.append(f"    Elemen : {f['element']}")
        if f["value"]:
            lines.append(f"    Nilai  : {f['value'][:120]}")
        if f["suggestion"]:
            lines.append(f"    Saran  : {f['suggestion']}")
    if report["emails"]:
        lines.append("-" * 68)
        lines.append("Email ditemukan: " + ", ".join(report["emails"]))
    for m in report["mx"]:
        lines.append(f"  MX {m['domain']}: {m['status']}" + (f" -> {', '.join(m['mx'])}" if m["mx"] else ""))
    lines.append("=" * 68)
    return "\n".join(lines)


def render_html(report: dict) -> str:
    esc = html.escape
    s = report["stats"]
    rows = []
    for i, f in enumerate(report["findings"], 1):
        rows.append(
            f"<tr class='sev-{esc(f['severity'])}'><td>{i}</td>"
            f"<td><span class='badge {esc(f['severity'])}'>{esc(SEVERITY_LABEL.get(f['severity'], f['severity']))}</span></td>"
            f"<td><code>{esc(f['code'])}</code></td><td>{f['line'] or '-'}</td>"
            f"<td>{esc(f['message'])}<div class='muted'>{esc(f['element'])}</div></td>"
            f"<td><code>{esc(f['value'])}</code></td><td>{esc(f['suggestion'])}</td></tr>"
        )
    if not rows:
        rows.append("<tr><td colspan='7'>Tidak ada masalah ditemukan. / No issues found.</td></tr>")
    mx_rows = "".join(
        f"<tr><td>{esc(m['domain'])}</td><td>{esc(m['status'])}</td><td>{esc(', '.join(m['mx']))}</td>"
        f"<td>{esc(', '.join(m.get('emails', [])))}</td></tr>" for m in report["mx"]
    )
    mx_section = (f"<h2>Verifikasi MX / MX check</h2><table><thead><tr><th>Domain</th><th>Status</th><th>MX</th>"
                  f"<th>Email</th></tr></thead><tbody>{mx_rows}</tbody></table>") if report["mx"] else ""
    return f"""<!doctype html>
<html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Laporan Audit - {esc(report['source'])}</title>
<style>
 body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f5f7fb;color:#1f2937}}
 header{{background:#0f766e;color:#fff;padding:24px 32px}} header h1{{margin:0 0 6px;font-size:22px}}
 main{{padding:24px 32px}} .cards{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}}
 .card{{background:#fff;border-radius:10px;padding:14px 18px;box-shadow:0 1px 3px rgba(0,0,0,.08);min-width:140px}}
 .card b{{display:block;font-size:24px}} table{{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden}}
 th,td{{padding:10px 12px;border-bottom:1px solid #e5e7eb;text-align:left;vertical-align:top;font-size:14px}}
 th{{background:#f0fdfa}} code{{font-size:12px;word-break:break-all}} .muted{{color:#6b7280;font-size:12px;margin-top:4px}}
 .badge{{padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;color:#fff}}
 .badge.high{{background:#dc2626}} .badge.medium{{background:#d97706}} .badge.low{{background:#0891b2}}
 footer{{padding:16px 32px;color:#6b7280;font-size:13px}} a{{color:#0f766e}}
</style></head><body>
<header><h1>Laporan Audit Website UMKM</h1>
<div>Sumber: {esc(report['source'])}</div><div>Waktu audit: {esc(report['audited_at'])}</div></header>
<main>
<div class="cards">
 <div class="card"><b>{s['links_total']}</b>Tautan diperiksa</div>
 <div class="card"><b>{s['whatsapp_links']}</b>Tautan WhatsApp</div>
 <div class="card"><b>{s['findings_total']}</b>Total temuan</div>
 <div class="card"><b>{s['by_severity']['high']}</b>Tinggi</div>
 <div class="card"><b>{s['by_severity']['medium']}</b>Sedang</div>
 <div class="card"><b>{s['by_severity']['low']}</b>Rendah</div>
</div>
<table><thead><tr><th>#</th><th>Tingkat</th><th>Kode</th><th>Baris</th><th>Masalah</th><th>Nilai</th><th>Saran</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<h2>Email ditemukan</h2><p>{esc(', '.join(report['emails'])) or '-'}</p>
{mx_section}
</main>
<footer>Dibuat dengan <a href="https://github.com/seventeen2007/umkm-wa-link-auditor">umkm-wa-link-auditor</a>
 oleh Alfin Nafiis Nasrullah &middot; <a href="https://katalog-digital.apps.grok.bot">Katalog &amp; Jasa</a></footer>
</body></html>
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="auditor.py",
        description="Audit website UMKM (file HTML atau URL) untuk tombol WhatsApp rusak, tautan mati, dan teks template.",
        epilog="Contoh: python auditor.py samples/toko-bermasalah.html --html laporan.html --json laporan.json",
    )
    p.add_argument("targets", nargs="+", help="File HTML lokal atau URL http(s)")
    p.add_argument("--html", metavar="FILE", help="Tulis laporan HTML (untuk banyak target dipakai sebagai folder)")
    p.add_argument("--json", metavar="FILE", help="Tulis laporan JSON (untuk banyak target dipakai sebagai folder)")
    p.add_argument("--check-mx", action="store_true", help="Verifikasi MX record domain email via Cloudflare DoH")
    p.add_argument("--timeout", type=float, default=15.0, help="Timeout unduh URL dalam detik (default 15)")
    p.add_argument("--quiet", action="store_true", help="Jangan tampilkan ringkasan di terminal")
    p.add_argument("--no-color", action="store_true", help="Matikan warna terminal")
    p.add_argument("--fail-on-issues", action="store_true", help="Keluar dengan kode 1 jika ada temuan")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _output_path(spec: str, target: str, multi: bool, ext: str) -> str:
    if not multi and not os.path.isdir(spec):
        return spec
    os.makedirs(spec, exist_ok=True)
    name = re.sub(r"^https?://", "", target)
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "report"
    if name.lower().endswith((".html", ".htm")):
        name = name.rsplit(".", 1)[0]
    return os.path.join(spec, f"{name}.{ext}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    multi = len(args.targets) > 1
    reports = []
    exit_code = 0
    for target in args.targets:
        try:
            content, source = load_source(target, timeout=args.timeout)
        except (OSError, urllib.error.URLError, ValueError) as exc:
            print(f"[ERROR] Gagal membaca {target}: {exc}", file=sys.stderr)
            exit_code = 2
            continue
        report = audit_html(content, source=source, check_mx=args.check_mx)
        reports.append(report)
        if not args.quiet:
            use_color = (not args.no_color) and sys.stdout.isatty()
            print(render_terminal(report, color=use_color))
        if args.html:
            path = _output_path(args.html, target, multi, "html")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(render_html(report))
            if not args.quiet:
                print(f"Laporan HTML: {path}")
        if args.json:
            path = _output_path(args.json, target, multi, "json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(report, fh, ensure_ascii=False, indent=2)
            if not args.quiet:
                print(f"Laporan JSON: {path}")
        if args.fail_on_issues and report["findings"] and exit_code == 0:
            exit_code = 1
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
