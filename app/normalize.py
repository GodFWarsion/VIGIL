"""URL cleaning: refang (hxxp, [.]), canonicalize, defang."""
import ipaddress
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

MAX_LEN = 2048


def refang(raw: str) -> str:
    s = (raw or "").strip()
    s = re.sub(r"(?i)hxxp", "http", s)
    return s.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[://]", "://")


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def defang(value: str) -> str:
    """Make a URL unclickable for safe display."""
    return value.replace("http", "hxxp", 1).replace(".", "[.]")


def parse(raw: str) -> dict:
    """Returns the canonical URL plus helpers. Raises ValueError for bad input.
    We NEVER connect to the URL; it is only sent as text to the three intel services."""
    s = refang(raw)
    if not s or len(s) > MAX_LEN or any(ch.isspace() for ch in s):
        raise ValueError("Enter a single URL, domain or IP (max 2048 characters, no spaces).")
    if "://" not in s:
        s = "http://" + s
    p = urlsplit(s)
    scheme = p.scheme.lower()
    if scheme not in ("http", "https", "ftp"):
        raise ValueError("Only http, https and ftp URLs are supported.")
    host = (p.hostname or "").lower().rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")  # punycode
    except UnicodeError:
        pass
    if not host or not (is_ip(host) or "." in host):
        raise ValueError("That does not look like a valid host.")
    try:
        port = p.port
    except ValueError:
        raise ValueError("Invalid port in URL.")
    default = {"http": 80, "https": 443, "ftp": 21}[scheme]
    userinfo = p.netloc.rpartition("@")[0]
    shown = f"[{host}]" if ":" in host else host
    netloc = shown if port in (None, default) else f"{shown}:{port}"
    if userinfo:
        netloc = f"{userinfo}@{netloc}"
    query = urlencode(sorted(parse_qsl(p.query, keep_blank_values=True)))
    path = p.path or "/"
    canonical = urlunsplit((scheme, netloc, path, query, ""))
    # Different feeds store the same URL in slightly different shapes, so try a few.
    variants = [s, canonical]
    if path == "/" and not query:
        variants.append(canonical.rstrip("/"))
    variants = list(dict.fromkeys(variants))
    return {
        "canonical": canonical, "host": host, "port": port or default,
        "is_ip": is_ip(host), "ip_global": is_ip(host) and ipaddress.ip_address(host.strip("[]")).is_global, "has_userinfo": bool(userinfo), "variants": variants,
    }
