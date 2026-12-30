"""Lightweight, explainable phishing triage for RFC 5322 .eml files."""
from __future__ import annotations

import argparse
import email
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from difflib import SequenceMatcher
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

MAX_FILE_SIZE = 10 * 1024 * 1024
KNOWN_BRANDS = ("microsoft.com", "google.com", "apple.com", "paypal.com", "amazon.com", "dhl.com", "fedex.com", "dropbox.com", "adobe.com", "linkedin.com")
VT_MAX_LOOKUPS = 4
URL_RE = re.compile(r"https?://[^\s<>\"'\])}]+", re.I)


@dataclass
class Finding:
    code: str
    title: str
    detail: str
    points: int


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(); self.links: list[tuple[str, str]] = []; self.active: tuple[str, str] | None = None; self.label_parts: list[str] = []
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            a = dict(attrs); href = (a.get("href") or "").strip(); label = " ".join((a.get("title") or "", a.get("aria-label") or ""))
            if href: self.active = (href, label.strip()); self.label_parts = []
    def handle_data(self, data: str) -> None:
        if self.active: self.label_parts.append(data)
    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self.active:
            href, label = self.active
            label = label or " ".join(" ".join(self.label_parts).split())
            self.links.append((href, label)); self.active = None; self.label_parts = []


def domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].strip().strip(".[]<> ").lower() if "@" in address else ""


def address_parts(value: str) -> tuple[str, str]:
    _, addr = parseaddr(value or "")
    return addr.lower(), domain_of(addr)


def auth_results(msg: email.message.Message) -> dict[str, str]:
    out: dict[str, str] = {}
    for header in msg.get_all("Authentication-Results", []):
        for item in re.split(r"[;\n]", str(header)):
            m = re.search(r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", item, re.I)
            if m: out[m.group(1).lower()] = m.group(2).lower()
    # Older mail gateways commonly emit SPF in Received-SPF instead.
    if "spf" not in out:
        for header in msg.get_all("Received-SPF", []):
            m = re.match(r"\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", str(header), re.I)
            if m:
                out["spf"] = m.group(1).lower()
                break
    return out


def lookalike(domain: str) -> str | None:
    if not domain: return None
    labels = domain.split(".")
    for brand in KNOWN_BRANDS:
        brand_labels = brand.split(".")
        base = labels[0]
        if domain == brand: continue
        # Catch common digit/letter substitutions and near-identical brand labels.
        normalized = base.replace("rn", "m").translate(str.maketrans({"1":"l", "0":"o", "3":"e", "5":"s"}))
        target = brand_labels[0]
        ratio = SequenceMatcher(None, normalized, target).ratio()
        if (normalized == target or (len(base) >= 5 and ratio >= .84)) and domain != brand:
            return brand
    return None


def extract_links(msg: email.message.Message) -> list[dict[str, str]]:
    found: dict[str, dict[str, str]] = {}
    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.get_content_disposition() == "attachment": continue
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"): continue
        try: body = part.get_content()
        except Exception:
            raw = part.get_payload(decode=True) or b""; body = raw.decode(part.get_content_charset() or "utf-8", "replace")
        if not isinstance(body, str): continue
        if ctype == "text/html":
            parser = LinkParser()
            try: parser.feed(body)
            except Exception: pass
            displayed_urls: set[str] = set()
            for href, label in parser.links:
                shown = next((x.strip() for x in URL_RE.findall(label)), "")
                if shown: displayed_urls.add(shown.rstrip(".,;:!?\")'"))
                found.setdefault(href, {"url": href, "displayed_url": shown})
        for url in URL_RE.findall(body):
            url = url.rstrip(".,;:!?\")'")
            if ctype == "text/html" and url in displayed_urls: continue
            found.setdefault(url, {"url": url, "displayed_url": ""})
    return list(found.values())


def vt_lookup(endpoint: str, api_key: str) -> dict[str, Any]:
    req = urllib.request.Request("https://www.virustotal.com/api/v3/" + endpoint, headers={"x-apikey": api_key, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=12) as res: return json.loads(res.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404: return {"status": "not_found"}
        detail = "Cuota o límite de peticiones alcanzado (HTTP 429)." if e.code == 429 else f"VirusTotal HTTP {e.code}"
        return {"status": "error", "detail": detail}
    except Exception as e: return {"status": "error", "detail": f"VirusTotal lookup failed: {e}"}


def vt_stats(result: dict[str, Any]) -> dict[str, Any]:
    if result.get("status"): return result
    attrs = result.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    return {"status": "found", "malicious": int(stats.get("malicious", 0)), "suspicious": int(stats.get("suspicious", 0)), "harmless": int(stats.get("harmless", 0)), "undetected": int(stats.get("undetected", 0))}


def analyze_bytes(raw: bytes, vt: bool = False) -> dict[str, Any]:
    if len(raw) > MAX_FILE_SIZE: raise ValueError(f"El archivo supera el límite de {MAX_FILE_SIZE // (1024*1024)} MB.")
    msg = email.message_from_bytes(raw, policy=policy.default)
    sender, sender_domain = address_parts(str(msg.get("From", "")))
    reply_to, reply_domain = address_parts(str(msg.get("Reply-To", "")))
    findings: list[Finding] = []
    def add(code: str, title: str, detail: str, points: int) -> None: findings.append(Finding(code, title, detail, points))
    auth = auth_results(msg)
    for key in ("spf", "dkim", "dmarc"):
        val = auth.get(key)
        if val in ("fail", "softfail", "permerror"):
            add("auth_" + key, f"{key.upper()} {val}", f"El resultado {key.upper()} indicado en Authentication-Results es {val}.", 25 if key == "dmarc" else 15)
        elif not val: add("auth_missing_" + key, f"{key.upper()} sin resultado", f"No se encontró un resultado {key.upper()} en Authentication-Results. Esto no demuestra por sí solo que el mensaje sea malicioso.", 3)
    if reply_to and sender_domain and reply_domain != sender_domain:
        add("reply_to_mismatch", "Reply-To no coincide con From", f"From usa {sender_domain} y Reply-To usa {reply_domain}.", 20)
    display, _ = parseaddr(str(msg.get("From", "")))
    display_l = display.casefold()
    for brand_name, brand_domain in (("microsoft", "microsoft.com"), ("google", "google.com"), ("apple", "apple.com"), ("paypal", "paypal.com"), ("amazon", "amazon.com"), ("dhl", "dhl.com"), ("fedex", "fedex.com"), ("dropbox", "dropbox.com"), ("adobe", "adobe.com"), ("linkedin", "linkedin.com")):
        if brand_name in display_l and sender_domain and not (sender_domain == brand_domain or sender_domain.endswith("." + brand_domain)):
            add("brand_display_mismatch", "Nombre de marca y dominio no coinciden", f"El nombre visible menciona {brand_name.title()}, pero el remitente usa {sender_domain}.", 20)
            break
    brand = lookalike(sender_domain)
    if brand: add("lookalike", "Dominio parecido a una marca", f"{sender_domain} se parece a {brand}; verifica el dominio por un canal independiente.", 25)
    links = extract_links(msg)
    for link in links:
        shown = link["displayed_url"]
        if shown:
            try:
                actual_host = urllib.parse.urlsplit(link["url"]).hostname or ""
                shown_host = urllib.parse.urlsplit(shown if "://" in shown else "https://" + shown).hostname or ""
                # Ordinary CTA text ("Ver factura") is not a displayed address.
                address_like = "://" in shown or ("." in shown and " " not in shown)
                if address_like and actual_host.lower() != shown_host.lower():
                    link["mismatch"] = "true"; add("link_mismatch", "Texto del enlace y destino distintos", f"El enlace muestra {shown_host or shown} pero apunta a {actual_host or link['url']}.", 20)
            except ValueError: pass
        try:
            parsed = urllib.parse.urlsplit(link["url"])
            if parsed.scheme not in ("http", "https") or not parsed.hostname: link["invalid"] = "true"; add("odd_link", "Enlace con formato inusual", f"Se encontró un enlace no web o malformado: {link['url'][:120]}.", 10)
            elif parsed.username or parsed.password: add("credential_url", "URL con usuario o contraseña", f"La URL contiene credenciales antes del host {parsed.hostname}.", 20)
            elif parsed.scheme == "http": add("http_link", "Enlace sin HTTPS", f"El enlace usa HTTP: {parsed.hostname}.", 5)
        except ValueError: pass
    attachments = []
    for part in msg.walk():
        if part.is_multipart(): continue
        filename = part.get_filename()
        if not filename: continue
        data = part.get_payload(decode=True) or b""
        attachments.append({"filename": filename, "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    vt_results: dict[str, Any] = {"enabled": False, "note": "No se consultó VirusTotal."}
    api_key = os.getenv("VT_API_KEY", "") if vt else ""
    if vt and not api_key:
        vt_results = {"enabled": False, "note": "Define VT_API_KEY para habilitar consultas."}
    elif api_key:
        vt_results = {"enabled": True, "attachments": {}, "links": {}, "lookup_limit": VT_MAX_LOOKUPS}
        remaining = VT_MAX_LOOKUPS
        for attachment in attachments[:remaining]:
            vt_results["attachments"][attachment["sha256"]] = vt_stats(vt_lookup("files/" + attachment["sha256"], api_key))
        remaining -= min(remaining, len(attachments))
        # VT URL IDs are base64url(SHA-256 of canonical URL), without padding.
        import base64
        for item in links[:remaining]:
            url_id = base64.urlsafe_b64encode(item["url"].encode()).decode().rstrip("=")
            vt_results["links"][item["url"]] = vt_stats(vt_lookup("urls/" + url_id, api_key))
        remaining -= min(remaining, len(links))
        vt_results["skipped_indicators"] = max(0, len(attachments) + len(links) - VT_MAX_LOOKUPS)
        if vt_results["skipped_indicators"]:
            vt_results["note"] = f"Se limitaron las consultas a {VT_MAX_LOOKUPS} indicadores para moderar el uso de cuota; quedaron {vt_results['skipped_indicators']} sin consultar."
        for sha, result in vt_results["attachments"].items():
            if result.get("malicious", 0): add("vt_file", "VirusTotal marca un adjunto", f"El hash {sha[:16]}… tiene {result['malicious']} detecciones maliciosas.", min(40, result["malicious"] * 10))
        for url, result in vt_results["links"].items():
            if result.get("malicious", 0): add("vt_url", "VirusTotal marca un enlace", f"{urllib.parse.urlsplit(url).hostname}: {result['malicious']} detecciones maliciosas.", min(40, result["malicious"] * 10))
    score = min(100, sum(f.points for f in findings))
    level = "alto" if score >= 60 else "medio" if score >= 30 else "bajo"
    action = "No abrir enlaces ni adjuntos; escalar al equipo de seguridad y conservar el correo original." if level == "alto" else "Verificar remitente y destinos por un canal independiente; no abrir adjuntos hasta confirmar." if level == "medio" else "No hay señales fuertes en estas comprobaciones; aplicar igualmente el proceso normal de la empresa."
    return {"verdict": {"score": score, "risk": level, "recommended_action": action}, "message": {"subject": str(msg.get("Subject", "(sin asunto)")), "from": str(msg.get("From", "")), "reply_to": str(msg.get("Reply-To", "")), "date": str(msg.get("Date", ""))}, "authentication_results": auth, "links": links, "attachments": attachments, "findings": [asdict(f) for f in findings], "virustotal": vt_results, "limitations": ["Los resultados SPF, DKIM y DMARC se leen de las cabeceras; no se revalidan criptográficamente.", "Un resultado ausente o un hash sin detecciones no garantiza que el mensaje sea seguro.", "VirusTotal recibe los indicadores consultados (hashes y URLs), nunca los adjuntos." if api_key else "VirusTotal no está habilitado; no se envió información a ese servicio."]}


def main() -> int:
    parser = argparse.ArgumentParser(description="Analiza un correo .eml con reglas explicables.")
    parser.add_argument("eml", type=Path); parser.add_argument("--virustotal", action="store_true", help="consultar VirusTotal usando VT_API_KEY")
    parser.add_argument("--json", action="store_true", help="imprimir el informe JSON completo")
    args = parser.parse_args()
    try:
        report = analyze_bytes(args.eml.read_bytes(), args.virustotal)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr); return 2
    if args.json: print(json.dumps(report, ensure_ascii=False, indent=2)); return 0
    print(f"Riesgo {report['verdict']['risk'].upper()} — {report['verdict']['score']}/100\nAsunto: {report['message']['subject']}\nDe: {report['message']['from']}\n")
    for finding in report["findings"]: print(f"- +{finding['points']} {finding['title']}: {finding['detail']}")
    print("\nAcción: " + report["verdict"]["recommended_action"])
    return 0

if __name__ == "__main__": raise SystemExit(main())
