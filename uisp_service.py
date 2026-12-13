#!/usr/bin/env python3
# UISP Service
# Last updated: 2026-12-12
# Changes: Action routes allow only ALLOWED_IPS (default 3.142.234.165).
#          The check runs before the shared-secret check and before any UISP call.
#          /health stays open. Secret handling, methods, paths, and response
#          shapes are unchanged.
import os, re, ipaddress, logging, time
from typing import Any, List
import requests
from fastapi import FastAPI, Request, HTTPException, Header
from fastapi.responses import JSONResponse

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("uisp")

app = FastAPI(title="UISP Service")
UISP_BASE = os.getenv("UISP_BASE_URL", "https://btwi.uisp.com/nms/api/v2.1").rstrip("/")
UISP_TOKEN = os.getenv("UISP_TOKEN")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET")
if not UISP_TOKEN or not WEBHOOK_SECRET:
    raise RuntimeError("UISP_TOKEN and WEBHOOK_SECRET required")

HEADERS = {"x-auth-token": UISP_TOKEN, "Accept": "application/json"}
SITE_DELETE_DELAY = 15  # seconds to wait after device delete before checking if site is empty

# /rename-cpe settings
# Separator between customer name and optional location. Placeholder until Jared finalizes it.
RENAME_LOCATION_SEPARATOR = os.getenv("RENAME_LOCATION_SEPARATOR", " - ")
# UISP alias limit: PayloadUnmsSettings.meta.alias has maxLength 30 in the NMS v2.1 spec.
UISP_ALIAS_MAX = 30
# airOS system.hostname is pushed only for these UISP identification.type values (comma list).
# airMax is the documented airOS family; add others (e.g. airFiber) only after testing on a real unit.
RENAME_HOSTNAME_AIROS_TYPES = {
    t.strip().lower() for t in os.getenv("RENAME_HOSTNAME_AIROS_TYPES", "airMax").split(",") if t.strip()
}
# Master switch for the radio push. Request param push_hostname can turn it off per call.
RENAME_PUSH_HOSTNAME = os.getenv("RENAME_PUSH_HOSTNAME", "true").strip().lower() in ("1", "true", "yes")
# Substituted for each whitespace run in the radio hostname only. The UISP alias is not changed.
RENAME_HOSTNAME_SPACE_CHAR = os.getenv("RENAME_HOSTNAME_SPACE_CHAR", "-")
# airOS 8 user guide describes Device Name but does not document a max length. 32 is the cap we send.
AIROS_HOSTNAME_MAX = 32
# Hyphen at the end so it is literal. A hyphen between 9 and _ would be a character range.
_HOSTNAME_DISALLOWED = re.compile(r"[^A-Za-z0-9_.-]")
# Keys accepted by PUT /devices/{id}/system/unms (PayloadUnmsSettings).
_UNMS_PAYLOAD_KEYS = ("overrideGlobal", "devicePingAddress", "devicePingIntervalNormal",
                      "devicePingIntervalOutage", "deviceTransmissionFrequency", "deviceGracePeriodOutage")
_UNMS_META_KEYS = ("alias", "note", "maintenance", "customIpAddress")

def norm_mac(v: Any) -> str:
    return re.sub(r"[^0-9a-fA-F]", "", str(v or "")).upper()

def norm_ip(v: Any) -> str:
    s = str(v or "").split("/")[0].strip()
    try:
        ip = ipaddress.ip_address(s)
        return str(ip) if ip.version == 4 else ""
    except:
        return ""

def device_ips(d: dict) -> List[str]:
    addrs = []
    if d.get("ipAddress"): addrs.append(d["ipAddress"])
    if d.get("ipAddressList"):
        lst = d["ipAddressList"]
        addrs.extend(lst if isinstance(lst, list) else [lst])
    return list({norm_ip(a) for a in addrs if norm_ip(a)})

def safe_ident(d: dict) -> dict:
    return d.get("identification") or {}

def safe_site_id(d: dict) -> str:
    ident = safe_ident(d)
    site = ident.get("site") or {}
    return str(site.get("id") or "")

def check_secret(req: Request, hdr: str | None):
    if (hdr or req.query_params.get("secret")) != WEBHOOK_SECRET:
        raise HTTPException(401, "Invalid or missing webhook secret")

def get_devices():
    r = requests.get(f"{UISP_BASE}/devices", headers=HEADERS, timeout=60)
    r.raise_for_status()
    raw = r.json()
    return raw if isinstance(raw, list) else raw.get("items") or raw.get("data") or []

def is_infra(device: dict) -> bool:
    ident = safe_ident(device)
    role = str(ident.get("role") or "") + str(ident.get("category") or "")
    return bool(re.search(r"(?i)ap|backhaul|gateway|router|switch|tower|access\.point|ptp", role))

def find_device_strict(mac: str, ip: str) -> dict:
    matches = [d for d in get_devices() if norm_mac(safe_ident(d).get("mac")) == mac]
    if len(matches) != 1:
        raise HTTPException(409, f"MAC did not uniquely identify a device (found {len(matches)})")
    if ip not in device_ips(matches[0]):
        raise HTTPException(409, "MAC matched but management IP did not match")
    if is_infra(matches[0]):
        raise HTTPException(403, "Potential infrastructure device — refused")
    return matches[0]

def find_device_cancel(mac: str, ip: str, name: str) -> tuple:
    """Returns (device, match_method). Tries MAC+IP first, then MAC+name (handles reversed/no-space names)."""
    devices = get_devices()
    mac_matches = [d for d in devices if norm_mac(safe_ident(d).get("mac")) == mac]
    if len(mac_matches) != 1:
        raise HTTPException(409, f"MAC did not uniquely identify a device (found {len(mac_matches)})")
    device = mac_matches[0]
    if is_infra(device):
        raise HTTPException(403, "Potential infrastructure device — refused")
    if ip and ip in device_ips(device):
        return device, "mac+ip"
    if name:
        dev_name = re.sub(r"[^a-z0-9]", "", str(safe_ident(device).get("name") or "").lower())
        input_clean = re.sub(r"[^a-z0-9]", "", name.lower())
        if dev_name and input_clean:
            if input_clean in dev_name or dev_name in input_clean:
                return device, "mac+name"
            for size in range(min(len(input_clean), 8), 3, -1):
                for i in range(len(input_clean) - size + 1):
                    if input_clean[i:i+size] in dev_name:
                        return device, "mac+name"
    raise HTTPException(409, "MAC matched but neither IP nor name matched")

# Whole-token only. Punctuation is split off first so "St." and "N." match.
# "street" is not expanded again.
_ADDRESS_ABBREV = {
    "st": "street",
    "ave": "avenue",
    "rd": "road",
    "dr": "drive",
    "ln": "lane",
    "n": "north",
    "s": "south",
    "e": "east",
    "w": "west",
    "hwy": "highway",
}
_STREET_SUFFIXES = {"street", "avenue", "road", "drive", "lane", "highway"}
_DIRECTIONS = {"north", "south", "east", "west"}
# Address-like keys, most specific first. description.address is the UISP
# SiteDescription field. note, contact, ipAddresses, and lat/long are not addresses.
_ADDRESS_FIELD_KEYS = (
    "address",
    "streetAddress",
    "street_address",
    "fullAddress",
    "full_address",
    "serviceAddress",
    "service_address",
)

def _alnum(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())

def _name_tokens(value: Any) -> set:
    """Letter-words of length 2 or more. Order is ignored by the caller."""
    return set(re.findall(r"[a-z]{2,}", str(value or "").lower()))

def reboot_names_match(input_name: Any, device_name: Any) -> bool:
    """Stricter than find_device_cancel. No 4-character substring window.

    Accept when the lowercase-alphanumeric forms are equal, or one contains the
    other and the shorter is at least 6 characters, or the sets of letter-words
    (2+ letters) are equal in any order ("Roberts Mike" vs "Mike Roberts").
    """
    left = _alnum(input_name)
    right = _alnum(device_name)
    if not left or not right:
        return False
    if left == right:
        return True
    shorter = left if len(left) <= len(right) else right
    if len(shorter) >= 6 and (left in right or right in left):
        return True
    left_tokens = _name_tokens(input_name)
    right_tokens = _name_tokens(device_name)
    return bool(left_tokens) and left_tokens == right_tokens

def _address_string(value: Any) -> str:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return ""

def _first_address_key(obj: Any) -> str:
    if not isinstance(obj, dict):
        return ""
    for key in _ADDRESS_FIELD_KEYS:
        found = _address_string(obj.get(key))
        if found:
            return found
    return ""

def address_from_site_obj(site: Any) -> str:
    """First non-blank address-like field on a site object.

    Order: the object's own address keys, then description (address first),
    then description.location, then location, then nested identification.
    """
    if not isinstance(site, dict):
        return ""
    found = _first_address_key(site)
    if found:
        return found
    description = site.get("description")
    found = _first_address_key(description)
    if found:
        return found
    if isinstance(description, dict):
        found = _first_address_key(description.get("location"))
        if found:
            return found
    found = _first_address_key(site.get("location"))
    if found:
        return found
    return _first_address_key(site.get("identification"))

def address_from_fetched_site(site: Any) -> str:
    """GET /sites/{id}: description.address, then the other address-like fields."""
    if not isinstance(site, dict):
        return ""
    description = site.get("description")
    if isinstance(description, dict):
        primary = _address_string(description.get("address"))
        if primary:
            return primary
    return address_from_site_obj(site)

def fetch_site(site_id: str) -> dict:
    """GET {UISP_BASE}/sites/{site_id}. Failures become an empty payload."""
    if not site_id:
        return {}
    url = f"{UISP_BASE}/sites/{site_id}"
    try:
        resp = requests.get(url, headers=HEADERS, timeout=45)
    except Exception as exc:
        log.info("site lookup failed site_id=%s error=%s", site_id, exc)
        return {}
    if resp.status_code != 200:
        log.info("site lookup failed site_id=%s status=%s", site_id, resp.status_code)
        return {}
    try:
        body = resp.json()
    except Exception as exc:
        log.info("site lookup failed site_id=%s error=%s", site_id, exc)
        return {}
    return body if isinstance(body, dict) else {}

def resolve_site_address(device: dict) -> str:
    """Site street address from the device payload, else GET /sites/{id}.

    Device fields checked first: identification.site, then a top-level site
    object. When those have no address string, GET {UISP_BASE}/sites/{site_id}
    and read description.address, then the other address-like fields.
    """
    ident = safe_ident(device)
    site = ident.get("site") if isinstance(ident.get("site"), dict) else None
    found = address_from_site_obj(site)
    if found:
        return found
    top = device.get("site")
    if isinstance(top, dict) and top is not site:
        found = address_from_site_obj(top)
        if found:
            return found
    site_id = str(site.get("id") or "") if site else ""
    if not site_id:
        return ""
    return address_from_fetched_site(fetch_site(site_id))

def _address_tokens(value: Any) -> list:
    text = re.sub(r"[^a-z0-9]+", " ", str(value or "").lower())
    return [_ADDRESS_ABBREV.get(tok, tok) for tok in text.split()]

def parse_address(value: Any) -> tuple:
    """Return (house_number, street_tokens, extra_tokens).

    house_number is the first all-digit token, kept as a string so "123" does
    not equal "0123". street_tokens run through the first street suffix and
    include one route number sitting immediately after that suffix. Everything
    after that (city, state, unit, zip) is extra_tokens.
    """
    house = ""
    rest = []
    for tok in _address_tokens(value):
        if not house and re.fullmatch(r"\d+", tok):
            house = tok
            continue
        rest.append(tok)
    suffix_at = next((i for i, tok in enumerate(rest) if tok in _STREET_SUFFIXES), None)
    if suffix_at is None:
        return house, rest, []
    street = rest[:suffix_at + 1]
    tail = rest[suffix_at + 1:]
    if tail and re.fullmatch(r"\d+", tail[0]):
        street.append(tail.pop(0))
    return house, street, tail

def _street_is_specific(street: list) -> bool:
    """Reject a house number plus only a direction and/or a bare suffix."""
    for tok in street:
        if tok in _DIRECTIONS or tok in _STREET_SUFFIXES:
            continue
        if re.fullmatch(r"\d+", tok):
            return True
        if re.search(r"[a-z]", tok) and len(tok) >= 2:
            return True
    return False

def addresses_match(input_address: Any, site_address: Any) -> bool:
    """House number exact, and street-name tokens equal after normalization.

    Abbreviations (st/street, ave/avenue, rd/road, dr/drive, ln/lane, n/north,
    s/south, e/east, w/west, hwy/highway) are expanded and punctuation is
    removed. When both sides have tokens after the street suffix (city, state,
    unit), those sets must be equal too. Tokens present on only one side are
    ignored, so a zip or city stored only in UISP still matches the street.
    """
    house_l, street_l, extra_l = parse_address(input_address)
    house_r, street_r, extra_r = parse_address(site_address)
    if not house_l or house_l != house_r:
        return False
    if not street_l or set(street_l) != set(street_r):
        return False
    if not _street_is_specific(street_l):
        return False
    if extra_l and extra_r and set(extra_l) != set(extra_r):
        return False
    return True

def reboot_dry_run(value: Any) -> bool:
    return str(value if value is not None else "").strip().lower() in ("1", "true", "yes")

def find_device_reboot(mac: str, ip: str, name: str, address: str) -> tuple:
    """Return (device, match_method, site_address).

    MAC must match exactly one device. Infrastructure is refused before any
    fallback. Then MAC+IP, else strict MAC+name, else MAC+site address.
    """
    matches = [d for d in get_devices() if norm_mac(safe_ident(d).get("mac")) == mac]
    if len(matches) != 1:
        raise HTTPException(409, f"MAC did not uniquely identify a device (found {len(matches)})")
    device = matches[0]
    if is_infra(device):
        raise HTTPException(403, "Potential infrastructure device — refused")
    if ip and ip in device_ips(device):
        return device, "mac+ip", resolve_site_address(device)
    if name and reboot_names_match(name, safe_ident(device).get("name")):
        return device, "mac+name", resolve_site_address(device)
    if address:
        site_address = resolve_site_address(device)
        if site_address and addresses_match(address, site_address):
            return device, "mac+address", site_address
    raise HTTPException(409, "MAC matched but IP, name, and address did not match")

def log_req(ep, wid, mac, ip, result, detail=""):
    log.info("workflow_id=%s endpoint=%s mac=%s ip=%s result=%s %s", wid or "-", ep, mac or "-", ip or "-", result, detail)

def ok(data: dict, status=200):
    data["result"] = "success"
    data["success"] = True
    return JSONResponse(data, status_code=status)

def fail(message: str, status=400, extra: dict = None):
    body = {"result": "failed", "success": False, "message": message}
    if extra:
        body.update(extra)
    return JSONResponse(body, status_code=status)

# Vision's source address. Used only when ALLOWED_IPS is unset or blank.
# Setting ALLOWED_IPS replaces this default; it does not add to it.
DEFAULT_ALLOWED_IPS = "3.142.234.165"
# Dedupes the invalid-entry warning. Holds the raw setting, which is never logged.
_allowlist_warned_for = None


def _ip_address(value: str | None):
    """One IP address. Blank, a list, or anything with whitespace is rejected."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or "," in text or any(ch.isspace() for ch in text):
        return None
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return None
    mapped = getattr(parsed, "ipv4_mapped", None)
    return mapped if mapped is not None else parsed


# Addresses that are Render's proxy (or not a unique public client).
# Not Python's is_private: this runtime also marks documentation ranges and
# loopback private, and those are clients, not the proxy. Loopback is a local
# caller. 10/8 is the peer this service sees on Render.
_PROXY_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "0.0.0.0/32",
        "fc00::/7",
        "fe80::/10",
        "::/128",
    )
)


def _peer_is_proxy(ip) -> bool:
    """True when the TCP peer is Render's proxy rather than the caller."""
    return any(ip.version == network.version and ip in network for network in _PROXY_NETWORKS)


def allowlist_networks():
    """CIDR networks from ALLOWED_IPS, or the Vision default when that var is unset."""
    global _allowlist_warned_for
    raw = os.environ.get("ALLOWED_IPS")
    using_default = raw is None or not str(raw).strip()
    text = DEFAULT_ALLOWED_IPS if using_default else str(raw)
    networks = []
    invalid = 0
    for part in text.split(","):
        item = part.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            invalid += 1
    if invalid and _allowlist_warned_for != text:
        log.warning("ALLOWED_IPS ignored %s entry that was not an IP or CIDR", invalid)
        _allowlist_warned_for = text
    return networks


def client_ip(request: Request):
    """Address checked against the allowlist.

    Render sends public traffic through Cloudflare, then its own proxy. The
    app's TCP peer is that proxy (a private address). Cloudflare overwrites
    CF-Connecting-IP with the address that connected to its edge, and Render
    forwards the header. True-Client-IP is used only when CF-Connecting-IP is
    absent. A present but unusable CF-Connecting-IP fails closed.

    X-Forwarded-For is never read. Render does not strip a value the caller
    sent; it appends. The leftmost entry is caller-controlled, and the
    rightmost entry on Render is a Cloudflare address, not the caller.

    When the TCP peer is not in those proxy ranges (a public address, a
    documentation address, or loopback), that peer is the client. Forwarding
    headers are ignored, so a direct caller cannot supply CF-Connecting-IP.
    Do not run uvicorn with --proxy-headers: that rewrites the peer to the
    rightmost X-Forwarded-For value.
    """
    peer = _ip_address(request.client.host) if request.client else None
    if peer is not None and not _peer_is_proxy(peer):
        return str(peer)
    cf_values = request.headers.getlist("cf-connecting-ip")
    if cf_values:
        if len(cf_values) == 1:
            found = _ip_address(cf_values[0])
            if found is not None:
                return str(found)
        return None
    true_values = request.headers.getlist("true-client-ip")
    if len(true_values) == 1:
        found = _ip_address(true_values[0])
        if found is not None:
            return str(found)
    return None


def ip_allowed(value) -> bool:
    ip = _ip_address(value) if isinstance(value, str) else None
    if ip is None:
        return False
    for network in allowlist_networks():
        if ip.version == network.version and ip in network:
            return True
    return False


def _is_open_path(path: str) -> bool:
    # Exact path only. /health/ would redirect and keep the query string.
    return path == "/health"


def _log_path(path: str) -> str:
    """Path only. A query string would contain the shared secret."""
    text = str(path or "/").replace("\r", "").replace("\n", "")
    return text.split("?", 1)[0] or "/"


class IpAllowlistMiddleware:
    """Reject action routes whose client is outside ALLOWED_IPS. /health stays open."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path") or "/"
        if _is_open_path(path):
            await self.app(scope, receive, send)
            return
        # Headers and the TCP peer only. Do not read the body or the query string.
        ip = client_ip(Request(scope))
        if not ip_allowed(ip):
            log.warning("denied client_ip=%s path=%s", ip or "-", _log_path(path))
            await fail("Forbidden", 403)(scope, receive, send)
            return
        await self.app(scope, receive, send)


app.add_middleware(IpAllowlistMiddleware)

@app.api_route("/remove-cpe", methods=["GET", "POST"])
async def remove_cpe(request: Request, x_webhook_secret: str | None = Header(None, alias="X-Webhook-Secret")):
    check_secret(request, x_webhook_secret)
    data = dict(request.query_params) if request.method == "GET" else await request.json()
    wid, mac, ip = data.get("workflow_id") or "", norm_mac(data.get("mac")), norm_ip(data.get("ip"))
    delete_site = str(data.get("delete_site") or "").lower() in ("1", "true", "yes")
    if not re.fullmatch(r"[A-F0-9]{12}", mac):
        return fail("Invalid or missing MAC", 400, {"workflow_id": wid})
    if not ip:
        return fail("Invalid or missing IP", 400, {"workflow_id": wid})
    try:
        dev = find_device_strict(mac, ip)
        ident = safe_ident(dev)
        did = str(ident.get("id") or "")
        site_id = safe_site_id(dev) or None
        url = f"{UISP_BASE}/devices/{did}"
        fr = requests.get(url, headers=HEADERS, timeout=45)
        fr.raise_for_status()
        fresh = fr.json()
        if (str(safe_ident(fresh).get("id") or "") != did or
            norm_mac(safe_ident(fresh).get("mac")) != mac or
            ip not in device_ips(fresh)):
            return fail("Fresh identity check failed", 409, {"workflow_id": wid})
        dr = requests.delete(url, headers=HEADERS, timeout=60)
        if dr.status_code not in (200, 204):
            return fail(f"UISP DELETE failed: {dr.text}", dr.status_code, {"workflow_id": wid})
        site_deleted, site_msg = False, None
        if delete_site and site_id:
            time.sleep(SITE_DELETE_DELAY)
            still = [d for d in get_devices() if safe_site_id(d) == site_id]
            if not still:
                sr = requests.delete(f"{UISP_BASE}/sites/{site_id}", headers=HEADERS, timeout=45)
                site_deleted = sr.status_code in (200, 204)
                site_msg = "Empty site also removed" if site_deleted else f"Site delete failed: {sr.status_code} {sr.text}"
            else:
                site_msg = f"Site not empty ({len(still)} device(s) remain)"
        log_req("/remove-cpe", wid, mac, ip, "success", f"device_id={did}")
        return ok({
            "message": "CPE removed from UISP",
            "workflow_id": wid, "device_id": did, "mac": mac, "ip": ip,
            "name": ident.get("name"), "site_id": site_id,
            "site_deleted": site_deleted, "site_message": site_msg
        })
    except HTTPException as e:
        log_req("/remove-cpe", wid, mac, ip, "failed", str(e.detail))
        return fail(str(e.detail), e.status_code, {"workflow_id": wid})
    except Exception as e:
        log_req("/remove-cpe", wid, mac, ip, "failed", str(e))
        return fail(str(e), 500, {"workflow_id": wid})

@app.api_route("/reboot-cpe", methods=["GET", "POST"])
async def reboot_cpe(request: Request, x_webhook_secret: str | None = Header(None, alias="X-Webhook-Secret")):
    """Reboot one CPE. MAC must be unique. Confirm with IP, strict name, or site address.

    IP is optional. Vision's cancel flow releases the management IP before reboot,
    so a missing or stale IP falls through to name and then to the UISP site
    address. Nothing is rebooted unless one of those confirms the same device.
    dry_run runs the same checks, including the offline check, and skips the POST.
    """
    check_secret(request, x_webhook_secret)
    data = dict(request.query_params) if request.method == "GET" else await request.json()
    wid = data.get("workflow_id") or ""
    mac = norm_mac(data.get("mac"))
    ip = norm_ip(data.get("ip"))
    name = str(data.get("name") or "").strip()
    address = str(data.get("address") or "").strip()
    dry_run = reboot_dry_run(data.get("dry_run"))
    if not re.fullmatch(r"[A-F0-9]{12}", mac):
        return fail("Invalid or missing MAC", 400, {"workflow_id": wid})
    try:
        dev, method, site_address = find_device_reboot(mac, ip, name, address)
        did = str(safe_ident(dev).get("id") or "")
        status = str(dev.get("overview", {}).get("status") or dev.get("status") or "").lower()
        if status in ("disconnected", "offline", "inactive", "unreachable", "down", ""):
            return fail("UISP cannot currently communicate with this device. It may be offline or unreachable. Please check power and connectivity before retrying.", 409, {"workflow_id": wid})
        body = {
            "workflow_id": wid,
            "device_id": did,
            "mac": mac,
            "ip": ip,
            "name": safe_ident(dev).get("name"),
            "site_address": site_address or None,
            "match_method": method,
            "status": status,
        }
        if dry_run:
            log_req("/reboot-cpe", wid, mac, ip, "success", f"device_id={did} match_method={method} dry_run")
            return ok({**body, "message": "Dry run — reboot not sent", "would_reboot": True})
        rr = requests.post(f"{UISP_BASE}/devices/{did}/reboot", headers=HEADERS, timeout=45)
        if rr.status_code not in (200, 202, 204):
            return fail(f"Reboot command failed: {rr.text}", rr.status_code, {"workflow_id": wid})
        log_req("/reboot-cpe", wid, mac, ip, "success", f"device_id={did} match_method={method}")
        return ok({**body, "message": "Reboot command sent"})
    except HTTPException as e:
        log_req("/reboot-cpe", wid, mac, ip, "failed", str(e.detail))
        return fail(str(e.detail), e.status_code, {"workflow_id": wid})
    except Exception as e:
        log_req("/reboot-cpe", wid, mac, ip, "failed", str(e))
        return fail(str(e), 500, {"workflow_id": wid})

@app.api_route("/cancel-cpe", methods=["GET", "POST"])
async def cancel_cpe(request: Request, x_webhook_secret: str | None = Header(None, alias="X-Webhook-Secret")):
    """Delete the matched CPE only. Do not check reachability and do not reboot.

    Vision reboots the CPE and handles a manual kick if that reboot fails, then calls
    this endpoint. Identity stays in find_device_cancel. An empty site is still removed
    after the device delete.
    """
    check_secret(request, x_webhook_secret)
    data = dict(request.query_params) if request.method == "GET" else await request.json()
    wid = data.get("workflow_id") or ""
    mac = norm_mac(data.get("mac"))
    ip = norm_ip(data.get("ip"))
    name = (data.get("name") or "").strip()
    if not re.fullmatch(r"[A-F0-9]{12}", mac):
        return fail("Invalid or missing MAC", 400, {"workflow_id": wid})
    try:
        dev, method = find_device_cancel(mac, ip, name)
        ident = safe_ident(dev)
        did = str(ident.get("id") or "")
        site_id = safe_site_id(dev) or None
        action = "device_deleted"
        dr = requests.delete(f"{UISP_BASE}/devices/{did}", headers=HEADERS, timeout=60)
        if dr.status_code not in (200, 204):
            return fail(f"Device delete failed: {dr.text}", dr.status_code, {"workflow_id": wid})
        site_deleted, site_msg = False, None
        if site_id:
            time.sleep(SITE_DELETE_DELAY)
            still = [d for d in get_devices() if safe_site_id(d) == site_id]
            if not still:
                sr = requests.delete(f"{UISP_BASE}/sites/{site_id}", headers=HEADERS, timeout=45)
                site_deleted = sr.status_code in (200, 204)
                site_msg = "Empty site also removed" if site_deleted else f"Site delete failed: {sr.status_code} {sr.text}"
            else:
                site_msg = f"Site not empty ({len(still)} device(s) remain)"
        log_req("/cancel-cpe", wid, mac, ip, "success", f"{action} method={method}")
        return ok({
            "message": "Cancel complete — device removed",
            "action": action,
            "workflow_id": wid,
            "device_id": did,
            "mac": mac,
            "name": ident.get("name"),
            "match_method": method,
            "site_id": site_id,
            "site_deleted": site_deleted,
            "site_message": site_msg
        })
    except HTTPException as e:
        log_req("/cancel-cpe", wid, mac, ip, "failed", str(e.detail))
        return fail(str(e.detail), e.status_code, {"workflow_id": wid})
    except Exception as e:
        log_req("/cancel-cpe", wid, mac, ip, "failed", str(e))
        return fail(str(e), 500, {"workflow_id": wid})

@app.api_route("/outage-check", methods=["GET", "POST"])
async def outage_check(request: Request, x_webhook_secret: str | None = Header(None, alias="X-Webhook-Secret")):
    check_secret(request, x_webhook_secret)
    data = dict(request.query_params) if request.method == "GET" else await request.json()
    wid, mac, ip = data.get("workflow_id") or "", norm_mac(data.get("mac")), norm_ip(data.get("ip"))
    if not re.fullmatch(r"[A-F0-9]{12}", mac):
        return fail("Invalid or missing MAC", 400, {"workflow_id": wid})
    if not ip:
        return fail("Invalid or missing IP", 400, {"workflow_id": wid})
    try:
        dev = find_device_strict(mac, ip)
        did = str(safe_ident(dev).get("id") or "")
        status = dev.get("overview", {}).get("status") or dev.get("status")
        last_seen = dev.get("overview", {}).get("lastSeen") or dev.get("lastSeen")
        outages = []
        try:
            orr = requests.get(f"{UISP_BASE}/outages", headers=HEADERS, timeout=30, params={"deviceId": did})
            if orr.status_code == 200:
                raw = orr.json()
                outages = raw if isinstance(raw, list) else raw.get("items") or raw.get("data") or []
        except: pass
        in_outage = len(outages) > 0 or str(status).lower() in ("disconnected", "offline", "inactive")
        log_req("/outage-check", wid, mac, ip, "success", f"in_outage={in_outage}")
        return ok({
            "workflow_id": wid, "device_id": did, "mac": mac, "ip": ip,
            "name": safe_ident(dev).get("name"), "status": status,
            "last_seen": last_seen, "in_outage": in_outage, "active_outages": len(outages)
        })
    except HTTPException as e:
        log_req("/outage-check", wid, mac, ip, "failed", str(e.detail))
        return fail(str(e.detail), e.status_code, {"workflow_id": wid})
    except Exception as e:
        log_req("/outage-check", wid, mac, ip, "failed", str(e))
        return fail(str(e), 500, {"workflow_id": wid})

@app.api_route("/device-status", methods=["GET", "POST"])
async def device_status(request: Request, x_webhook_secret: str | None = Header(None, alias="X-Webhook-Secret")):
    check_secret(request, x_webhook_secret)
    data = dict(request.query_params) if request.method == "GET" else await request.json()
    wid, mac, ip = data.get("workflow_id") or "", norm_mac(data.get("mac")), norm_ip(data.get("ip"))
    if not re.fullmatch(r"[A-F0-9]{12}", mac):
        return fail("Invalid or missing MAC", 400, {"workflow_id": wid})
    if not ip:
        return fail("Invalid or missing IP", 400, {"workflow_id": wid})
    try:
        dev = find_device_strict(mac, ip)
        did = str(safe_ident(dev).get("id") or "")
        dr = requests.get(f"{UISP_BASE}/devices/{did}", headers=HEADERS, timeout=45)
        dr.raise_for_status()
        detail = dr.json()
        ov = detail.get("overview") or {}
        ident = safe_ident(detail)
        fw = detail.get("firmware") or {}
        signal = next((i.get("wireless") for i in (detail.get("interfaces") or []) if isinstance(i, dict) and i.get("wireless")), None)
        log_req("/device-status", wid, mac, ip, "success")
        return ok({
            "workflow_id": wid, "device_id": did, "mac": mac, "ip": ip,
            "name": ident.get("name"), "status": ov.get("status"), "last_seen": ov.get("lastSeen"),
            "uptime": ov.get("uptime"), "cpu": ov.get("cpu"), "ram": ov.get("ram"),
            "firmware_version": fw.get("version") or ident.get("firmwareVersion"),
            "model": ident.get("model"), "signal": signal, "site_id": safe_site_id(detail) or None
        })
    except HTTPException as e:
        log_req("/device-status", wid, mac, ip, "failed", str(e.detail))
        return fail(str(e.detail), e.status_code, {"workflow_id": wid})
    except Exception as e:
        log_req("/device-status", wid, mac, ip, "failed", str(e))
        return fail(str(e), 500, {"workflow_id": wid})

@app.api_route("/signal-history", methods=["GET", "POST"])
async def signal_history(request: Request, x_webhook_secret: str | None = Header(None, alias="X-Webhook-Secret")):
    check_secret(request, x_webhook_secret)
    data = dict(request.query_params) if request.method == "GET" else await request.json()
    wid, mac, ip = data.get("workflow_id") or "", norm_mac(data.get("mac")), norm_ip(data.get("ip"))
    interval = data.get("interval") or "day"
    if not re.fullmatch(r"[A-F0-9]{12}", mac):
        return fail("Invalid or missing MAC", 400, {"workflow_id": wid})
    if not ip:
        return fail("Invalid or missing IP", 400, {"workflow_id": wid})
    try:
        dev = find_device_strict(mac, ip)
        did = str(safe_ident(dev).get("id") or "")
        sr = requests.get(f"{UISP_BASE}/devices/{did}/statistics", headers=HEADERS, timeout=45, params={"interval": interval})
        stats = sr.json() if sr.status_code == 200 else {"note": "non-200", "status_code": sr.status_code}
        log_req("/signal-history", wid, mac, ip, "success", f"interval={interval}")
        return ok({
            "workflow_id": wid, "device_id": did, "mac": mac, "ip": ip,
            "name": safe_ident(dev).get("name"), "interval": interval, "statistics": stats
        })
    except HTTPException as e:
        log_req("/signal-history", wid, mac, ip, "failed", str(e.detail))
        return fail(str(e.detail), e.status_code, {"workflow_id": wid})
    except Exception as e:
        log_req("/signal-history", wid, mac, ip, "failed", str(e))
        return fail(str(e), 500, {"workflow_id": wid})

def truthy(v: Any) -> bool:
    return str(v if v is not None else "").strip().lower() in ("1", "true", "yes", "on")

def build_rename(name: Any, location: Any) -> str:
    """Name exactly as Vision sent it (outer whitespace trimmed). A non-blank location is appended."""
    base = str(name or "").strip()
    loc = str(location or "").strip()
    return f"{base}{RENAME_LOCATION_SEPARATOR}{loc}" if loc else base

def _uisp_err(resp) -> str:
    return f"{resp.status_code} {getattr(resp, 'text', '')}".strip()

class UispCallError(Exception):
    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status

def uisp_get_json(url: str) -> dict:
    r = requests.get(url, headers=HEADERS, timeout=45)
    if r.status_code != 200:
        raise UispCallError(f"UISP GET {url.replace(UISP_BASE, '')} failed: {_uisp_err(r)}")
    return r.json() or {}

def unms_payload(current: dict, alias: str) -> dict:
    """Body for PUT /devices/{id}/system/unms that keeps current settings and changes only meta.alias."""
    body = {k: current[k] for k in _UNMS_PAYLOAD_KEYS if current.get(k) is not None}
    body["overrideGlobal"] = bool(current.get("overrideGlobal", False))
    meta_cur = current.get("meta") or {}
    meta = {k: meta_cur[k] for k in _UNMS_META_KEYS if meta_cur.get(k) is not None}
    meta["maintenance"] = bool(meta_cur.get("maintenance", False))
    meta["alias"] = alias
    body["meta"] = meta
    return body

def sanitize_hostname(name: Any) -> str:
    """airOS hostname derived from the alias. Does not modify the alias itself.

    Whitespace runs become RENAME_HOSTNAME_SPACE_CHAR (default "-"). Characters
    outside [A-Za-z0-9-_.] are removed, repeated "-" collapse, leading and trailing
    "-" are removed, and the result is capped at AIROS_HOSTNAME_MAX.
    """
    text = re.sub(r"\s+", RENAME_HOSTNAME_SPACE_CHAR, str(name or ""))
    text = _HOSTNAME_DISALLOWED.sub("", text)
    text = re.sub(r"-{2,}", "-", text).strip("-")
    return text[:AIROS_HOSTNAME_MAX].strip("-")

def uisp_error_message(resp) -> str:
    """UISP's own error message, preferring JSON `message` over the raw body."""
    body = None
    try:
        body = resp.json()
    except Exception:
        body = None
    if isinstance(body, dict) and str(body.get("message") or "").strip():
        return str(body["message"]).strip()
    text = str(getattr(resp, "text", "") or "").strip()
    return text or f"HTTP {getattr(resp, 'status_code', '')}".strip()

def unms_alias(settings: Any) -> str:
    meta = settings.get("meta") if isinstance(settings, dict) else None
    if not isinstance(meta, dict):
        return ""
    return meta.get("alias") or ""

@app.api_route("/rename-cpe", methods=["GET", "POST"])
async def rename_cpe(request: Request, x_webhook_secret: str | None = Header(None, alias="X-Webhook-Secret")):
    """Rename a CPE in UISP (device alias) and push a sanitized hostname to the radio where supported.

    Strict MAC + management IP match; infrastructure devices refused. New name is the name Vision
    sends (outer whitespace trimmed) plus RENAME_LOCATION_SEPARATOR + location when location is non-blank.
    That string is stored as the UISP alias unchanged.
    UISP:  PUT /devices/{id}/system/unms  (meta.alias). A non-2xx response is still success when a
           re-read shows meta.alias already equals the requested name (UISP 422s after saving the
           alias while trying to sync it onto the radio hostname itself).
    Radio: PUT /devices/airos/{id}/configuration?isComposeRequest=false  (system.hostname), airOS
           types only. The hostname is sanitize_hostname(new_name), not the alias.
    dry_run=true reports what would change and writes nothing. new_name and new_hostname are both returned.
    """
    check_secret(request, x_webhook_secret)
    data = dict(request.query_params) if request.method == "GET" else await request.json()
    wid, mac, ip = data.get("workflow_id") or "", norm_mac(data.get("mac")), norm_ip(data.get("ip"))
    dry_run = truthy(data.get("dry_run"))
    push_hostname = RENAME_PUSH_HOSTNAME and (data.get("push_hostname") in (None, "") or truthy(data.get("push_hostname")))
    new_name = build_rename(data.get("name"), data.get("location"))
    new_hostname = sanitize_hostname(new_name)
    if not re.fullmatch(r"[A-F0-9]{12}", mac):
        return fail("Invalid or missing MAC", 400, {"workflow_id": wid})
    if not ip:
        return fail("Invalid or missing IP", 400, {"workflow_id": wid})
    if not str(data.get("name") or "").strip():
        return fail("Invalid or missing name", 400, {"workflow_id": wid})
    if len(new_name) > UISP_ALIAS_MAX:
        return fail(f"New name is {len(new_name)} characters; UISP alias limit is {UISP_ALIAS_MAX}", 400,
                    {"workflow_id": wid, "new_name": new_name, "new_hostname": new_hostname})
    did = None
    changed = {"uisp": False, "radio": False}
    uisp_warning = None

    def failure_extra():
        extra = {"workflow_id": wid, "device_id": did, "new_name": new_name,
                 "new_hostname": new_hostname, "changed": changed}
        if uisp_warning:
            extra["uisp_warning"] = uisp_warning
        return extra

    try:
        dev = find_device_strict(mac, ip)
        ident = safe_ident(dev)
        did = str(ident.get("id") or "")
        dev_type = str(ident.get("type") or "")
        old_name = ident.get("displayName") or ident.get("name")
        base = {"workflow_id": wid, "device_id": did, "mac": mac, "ip": ip, "match_method": "mac+ip",
                "device_type": dev_type or None, "old_name": old_name, "new_name": new_name,
                "new_hostname": new_hostname, "dry_run": dry_run}

        # UISP side: current alias from device-specific UISP settings.
        unms = uisp_get_json(f"{UISP_BASE}/devices/{did}/system/unms")
        old_alias = unms_alias(unms)
        # Already named if the alias matches, or there is no alias and the shown name already matches.
        uisp_needed = not (old_alias == new_name or (not old_alias and old_name == new_name))

        # Radio side: airOS hostname, only for configured types. Compare against the sanitized hostname.
        radio_supported = dev_type.lower() in RENAME_HOSTNAME_AIROS_TYPES
        radio_status, old_hostname, airos_cfg = None, None, None
        if not push_hostname:
            radio_status = "skipped_disabled"
        elif not radio_supported:
            radio_status = "unsupported_device_type"
        elif not new_hostname:
            radio_status = "skipped_empty_hostname"
        else:
            airos_cfg = uisp_get_json(f"{UISP_BASE}/devices/airos/{did}/configuration")
            old_hostname = (airos_cfg.get("system") or {}).get("hostname")
            radio_status = "already_named" if old_hostname == new_hostname else "pending"
        base["old_hostname"] = old_hostname
        radio_needed = radio_status == "pending"

        if not uisp_needed and not radio_needed:
            log_req("/rename-cpe", wid, mac, ip, "success", f"device_id={did} no_change")
            return ok({**base, "message": "Already named — no change", "changed": changed,
                       "would_change": changed, "radio_status": radio_status})

        if dry_run:
            would = {"uisp": uisp_needed, "radio": radio_needed}
            log_req("/rename-cpe", wid, mac, ip, "success", f"device_id={did} dry_run would={would}")
            return ok({**base, "message": "Dry run — no changes made", "changed": changed,
                       "would_change": would, "radio_status": "would_push" if radio_needed else radio_status})

        if uisp_needed:
            ur = requests.put(f"{UISP_BASE}/devices/{did}/system/unms", headers=HEADERS, timeout=45,
                              json=unms_payload(unms, new_name))
            if ur.status_code in (200, 204):
                changed["uisp"] = True
            else:
                # UISP writes meta.alias, then tries to copy that alias onto the radio hostname
                # and returns 422 "Failed to update wireless device hostname by alias." when the
                # copy fails. The alias is what this step owns; the hostname push below is ours.
                warning = uisp_error_message(ur)
                try:
                    fresh = uisp_get_json(f"{UISP_BASE}/devices/{did}/system/unms")
                except UispCallError as read_err:
                    raise UispCallError(
                        f"UISP rename failed: {_uisp_err(ur)} (alias re-read failed: {read_err})",
                        ur.status_code if ur.status_code >= 400 else 502,
                    )
                if unms_alias(fresh) != new_name:
                    raise UispCallError(
                        f"UISP rename failed: {_uisp_err(ur)}",
                        ur.status_code if ur.status_code >= 400 else 502,
                    )
                changed["uisp"] = True
                uisp_warning = warning

        if radio_needed:
            system = dict(airos_cfg.get("system") or {})
            system["hostname"] = new_hostname
            rr = requests.put(f"{UISP_BASE}/devices/airos/{did}/configuration", headers=HEADERS, timeout=60,
                              params={"isComposeRequest": "false"}, json={"system": system})
            if rr.status_code not in (200, 202, 204):
                raise UispCallError(f"Radio hostname push failed: {_uisp_err(rr)}", rr.status_code if rr.status_code >= 400 else 502)
            try:
                st = rr.json() if rr.status_code == 200 else {}
            except Exception:
                st = {}
            if isinstance(st, dict) and st.get("result") is False:
                raise UispCallError(f"Radio hostname push failed: {st.get('message') or 'UISP returned result=false'}")
            changed["radio"] = True
            radio_status = "pushed"

        detail = f"device_id={did} changed={changed}"
        if uisp_warning:
            detail += f" uisp_warning={uisp_warning}"
        log_req("/rename-cpe", wid, mac, ip, "success", detail)
        body = {**base, "message": "CPE renamed", "changed": changed, "radio_status": radio_status}
        if uisp_warning:
            body["uisp_warning"] = uisp_warning
        return ok(body)
    except HTTPException as e:
        log_req("/rename-cpe", wid, mac, ip, "failed", str(e.detail))
        return fail(str(e.detail), e.status_code, {"workflow_id": wid})
    except UispCallError as e:
        log_req("/rename-cpe", wid, mac, ip, "failed", str(e))
        return fail(str(e), e.status, failure_extra())
    except Exception as e:
        log_req("/rename-cpe", wid, mac, ip, "failed", str(e))
        return fail(str(e), 500, failure_extra())

@app.get("/health")
def health():
    return {"result": "success", "status": "ok"}
