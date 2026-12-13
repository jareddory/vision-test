# UISP Automation Webhooks

Internal webhooks that Fibersmith Vision workflows call to perform actions in UISP.
All device endpoints require a shared secret and a client IP in the allowlist.
Every response includes a result field (success or failed) so Vision can trigger manual tasks on failure.

Base URL: https://vision-test-yz19.onrender.com

## Authentication

Pass the shared secret either as a query parameter (?secret=YOUR_SECRET) or header (X-Webhook-Secret: YOUR_SECRET).

The IP allowlist does not change this. Vision can keep sending `?secret=`.

## IP allowlist

Action routes accept a request only when the client address is in `ALLOWED_IPS`. The check runs before the shared-secret check and before any UISP call. Any other address gets HTTP 403 and no UISP call:

{
  "result": "failed",
  "success": false,
  "message": "Forbidden"
}

The denial log line is `denied client_ip=<ip> path=<path>`. The path is the URL path only. The query string is not logged, because that is where Vision sends the secret.

`/health` is not restricted. It stays open so a health check does not have to come from Vision, and it returns only `{"result":"success","status":"ok"}`.

Every other route is restricted, including `/docs`. A new route is restricted too, unless it is `/health`.

### Client IP

This service is behind Cloudflare and then Render's proxy. The app's TCP peer is Render's proxy (a private 10.x address). Cloudflare sets `CF-Connecting-IP` to the address that connected to Cloudflare and overwrites a value the caller sent. Render forwards that header. Those headers are consulted only when the TCP peer is that proxy. `True-Client-IP` is used only when `CF-Connecting-IP` is missing. If the peer is a public or loopback address, that peer is the client and the headers are ignored.

`X-Forwarded-For` is not used for the allowlist. Render keeps a value the caller sent and appends to it, so the leftmost address can be spoofed. On Render the rightmost address is a Cloudflare address, not the caller.

### ALLOWED_IPS

Comma-separated IPv4 or IPv6 addresses and CIDR ranges.

- Unset or blank: `3.142.234.165` (Vision's source address). A deploy with no environment change locks action routes to Vision.
- Set: replaces the default. It does not add to it. To allow another address and keep Vision, set the full list, including Vision:

ALLOWED_IPS=3.142.234.165,203.0.113.10

A single address may be written as `203.0.113.10` or `203.0.113.10/32`. A range is a CIDR, such as `203.0.113.0/24`. An entry that is not an IP or CIDR is ignored. If every entry is invalid, no address is allowed (the default is not restored).

## Consistent response format

Success:
{
  "result": "success",
  "success": true,
  "message": "...",
  "workflow_id": "..."
}

Failure:
{
  "result": "failed",
  "success": false,
  "message": "error reason",
  "workflow_id": "..."
}

### Vision manual-task setup (all endpoints)

Webhook Response Field: result
Webhook Response Value: failed

When result equals failed, create the manual task.

## Endpoints

- /remove-cpe (GET/POST) — Delete a CPE. Optionally delete empty site. Params: mac, ip, delete_site=true
- /reboot-cpe (GET/POST) — Reboot a CPE (refuses if unreachable). MAC must be unique. Confirms with IP, then a strict name, then the UISP site address, so a stale IP does not block cancel. Params: mac (required), ip (optional), name (optional), address (optional), dry_run (optional)
- /cancel-cpe (GET/POST) — For cancellations. Deletes the matched CPE and, if the site is then empty, the site. Does not check whether the CPE is offline and does not reboot (Vision owns reboot and manual kick-on-fail first). Name fallback if IP fails. Params: mac, name (recommended), ip (optional)
- /rename-cpe (GET/POST) — Rename a CPE in UISP and push a sanitized hostname to the radio (airMAX/airOS only for now). Strict MAC + IP match. Params: mac, ip, name, location (optional; blank = none), dry_run (optional), push_hostname (optional, default true)
- /outage-check (GET/POST) — Check if device is offline or in an outage. Params: mac, ip
- /device-status (GET/POST) — Detailed status. Params: mac, ip
- /signal-history (GET/POST) — Signal statistics. Params: mac, ip, interval
- /health (GET) — Health check. No auth, not IP-restricted, and no customer data.

### Common parameters

- mac — Device MAC address
- ip — Management IP (required for most; optional for /cancel-cpe and /reboot-cpe)
- secret — Shared webhook secret
- workflow_id — (optional) Vision Workflow Process ID
- name — Customer name. /cancel-cpe uses a partial match. /reboot-cpe uses a stricter match (see below).
- address — (for /reboot-cpe) Service address compared to the UISP site address
- dry_run — optional. For /reboot-cpe, `1`, `true`, or `yes` runs the checks and does not reboot. /rename-cpe treats those the same way (and also `on`) and does not write.

### Example calls

Cancel CPE:
https://vision-test-yz19.onrender.com/cancel-cpe?mac=24:5A:4C:0E:1C:18&name=Scott%20Swanson&secret=YOUR_SECRET&workflow_id=WF-123

Remove CPE:
https://vision-test-yz19.onrender.com/remove-cpe?mac=70:A7:41:44:AC:10&ip=172.20.170.196&secret=YOUR_SECRET&workflow_id=WF-123

Reboot (cancel flow — send mac, ip, name, and address; IP may already have been released):
https://vision-test-yz19.onrender.com/reboot-cpe?mac=70:A7:41:44:AC:10&ip=172.20.170.196&name=Mike%20Roberts&address=123%20N%20Main%20St&dry_run=true&secret=YOUR_SECRET&workflow_id=WF-123

Device status:
https://vision-test-yz19.onrender.com/device-status?mac=70:A7:41:44:AC:10&ip=172.20.170.196&secret=YOUR_SECRET&workflow_id=WF-123

## /reboot-cpe details

Reboots the matched CPE. The offline check is unchanged: UISP status `disconnected`, `offline`, `inactive`, `unreachable`, `down`, or blank returns 409 and does not reboot. `dry_run` runs that check too and does not POST the reboot.

Vision's cancel flow should send `mac`, `ip`, `name`, and `address` every time. Vision often changes or releases the CPE IP before this call, so IP alone is no longer required.

1. Requires `mac`. `ip`, `name`, and `address` are optional. GET query params and POST JSON use the same secret check.
2. MAC must match exactly one UISP device, otherwise 409 (`MAC did not uniquely identify a device`). An infrastructure device (AP, backhaul, gateway, and the other `is_infra` roles) is refused with 403.
3. Match order, first hit wins:
   - `mac+ip` when `ip` is present and is one of the device's management IPs.
   - `mac+name` when `name` matches `identification.name`. This is stricter than /cancel-cpe. Both sides are lowercased to letters and digits. They match if those strings are equal, or if one contains the other and the shorter is at least 6 characters, or if the sets of letter-words (2+ letters) are equal in any order (`Roberts Mike` matches `Mike Roberts`). There is no 4-character substring window. `Mike` does not match `Mike Roberts`.
   - `mac+address` when `address` matches the UISP site address (below).
4. If none of those match, the response is 409 `MAC matched but IP, name, and address did not match` and the reboot is not sent.
5. `dry_run` of `1`, `true`, or `yes` returns success with `would_reboot` true, `device_id`, the device `name`, `site_address` (null when UISP has none), `match_method`, and `status`. It does not POST `/devices/{id}/reboot`.
6. Otherwise POST `/devices/{id}/reboot`. Success includes `match_method` (also written on the success log line as `match_method=...`) and `site_address` (null when UISP has none).

### Site address fields

The address is read from the device payload first. On `identification.site`, then on a top-level `site` object if the device has one, the first non-blank string wins:

- `address`, `streetAddress`, `street_address`, `fullAddress`, `full_address`, `serviceAddress`, `service_address`
- the same keys on `description` (`description.address` is first)
- the same keys on `description.location`
- the same keys on `location`
- the same keys on nested `identification`

When the device payload has no address string, the service GETs `{UISP_BASE}/sites/{identification.site.id}` and reads:

1. `description.address` (UISP `SiteDescription.address`)
2. the other address-like keys listed above, if `description.address` is missing or blank

These are not addresses and are never used: `description.note`, `description.contact`, `description.ipAddresses`, `description.location.latitude`, `description.location.longitude`, and the site name. If the site GET fails, the body is not an object, or no address field is set, the address check simply does not match. A failed lookup does not fail a reboot that already matched by IP or name; `site_address` is null in that case.

### Address comparison

Both strings are lowercased, punctuation is stripped, and these whole words are expanded: st/street, ave/avenue, rd/road, dr/drive, ln/lane, n/north, s/south, e/east, w/west, hwy/highway. The house number is the first all-digit token and must be equal as text (`123` does not match `456` or `0123`). Street-name tokens run through the first street suffix (and a route number immediately after it, such as `County Road 12`) and must be equal as a set. A house number with only a direction and a suffix (`123 N St`) does not match. City, state, unit, and ZIP after the suffix are compared only when both sides have them, so `123 N. Main St.` matches a UISP address of `123 North Main Street, Springfield, WI 62701`. When both sides include that trailing text, it must be the same (`Springfield` does not match `Shelbyville`).

## /cancel-cpe details

Delete-only. This endpoint does not check reachability and does not reboot the CPE. Vision reboots first and opens a manual task if that reboot fails, then calls cancel to remove the device.

1. Requires MAC.
2. Tries MAC + IP match first (if IP provided).
3. If IP missing or does not match, falls back to partial name match (handles reversed names like sohncindy vs Cindy Sohn, missing spaces, etc.). The name fallback is unchanged.
4. If the MAC is not unique, or neither IP nor name matches, fails closed (409). Infrastructure devices are refused (403).
5. Deletes the CPE from UISP.
6. Deletes the site if it is now empty.
7. Returns result: success or result: failed, with success, message, and workflow_id. Success sets action to device_deleted.

## /rename-cpe details

Draft endpoint. Renames the matched CPE in UISP and, for airOS radios, pushes a sanitized hostname.

1. Requires mac, ip and name. Strict MAC + management IP match (same as /remove-cpe). Infrastructure devices are refused (403). No name fallback.
2. New name = name exactly as Vision sends it (only leading/trailing spaces trimmed; case and inner spaces kept). If location is non-blank, the new name is name + RENAME_LOCATION_SEPARATOR + location (default " - ", e.g. "John Doe - Shop"). A blank or whitespace-only location is treated as absent, so Vision can always send the field. This exact string is the UISP alias (`new_name`). It is not sanitized.
3. UISP rename: sets the device alias with PUT /devices/{id}/system/unms, keeping the device's other UISP settings (note, maintenance, ping settings). UISP limits the alias to 30 characters; longer names fail with 400 before anything is changed.
4. If that PUT returns an error, including HTTP 422 `{"message":"Failed to update wireless device hostname by alias."}`, the service re-reads GET /devices/{id}/system/unms. UISP saves `meta.alias` and then tries to copy the alias onto the radio hostname itself; on airOS (seen on a PBE-5AC-Gen2 running 8.7.25) that copy fails with 422 even though the alias was stored. When the re-read shows `meta.alias` equal to the requested name, the UISP rename counts as successful (`changed.uisp` true), the response includes `uisp_warning` set to UISP's error message, and the service continues to its own hostname push. When the alias did not change, the call fails the same way as any other UISP rename error and the radio is not touched.
5. Radio hostname (airOS only): the alias is sanitized for the radio and only the radio. Whitespace runs are replaced with RENAME_HOSTNAME_SPACE_CHAR (default `-`). Characters outside `[A-Za-z0-9-_.]` are removed, repeated `-` are collapsed, leading and trailing `-` are trimmed, and the result is capped at 32 characters. The airOS 8 user guide describes Device Name and does not document a maximum length; 32 is the limit this service enforces. The sanitized value is `new_hostname`. The service reads GET /devices/airos/{id}/configuration and sends back only the system section with `hostname` set to `new_hostname` via PUT /devices/airos/{id}/configuration?isComposeRequest=false. `already_named` and `would_push` compare the radio's current hostname to `new_hostname`, not to the alias. Other device types (airFiber, Wave, LTU, airCube, ONU, …) get radio_status `unsupported_device_type` and are renamed in UISP only. Pass push_hostname=false to skip the radio push for one call. If sanitizing leaves an empty hostname, the push is skipped with radio_status `skipped_empty_hostname`.
6. A later call where the alias already matches and the radio hostname does not equal `new_hostname` still pushes the hostname. That repairs a device left with the alias saved and the old hostname (for example alias `Mike Roberts`, hostname `robertsmichael`, pushed hostname `Mike-Roberts`).
7. If the alias already matches and the radio hostname already equals `new_hostname` (or the radio push does not apply), the call returns success with message "Already named — no change".
8. dry_run=true does the lookups and returns `would_change`, `new_name`, and `new_hostname` without writing anything.

Example:
https://vision-test-yz19.onrender.com/rename-cpe?mac=70:A7:41:44:AC:10&ip=172.20.170.196&name=John%20Doe&location=Shop&dry_run=true&secret=YOUR_SECRET&workflow_id=WF-123

Success response fields: old_name, new_name, new_hostname, old_hostname, device_id, device_type, match_method (mac+ip), changed {uisp, radio}, would_change (dry_run / no-change), uisp_warning (present when UISP returned an error after the alias had saved), radio_status (pushed, would_push, already_named, unsupported_device_type, skipped_disabled, skipped_empty_hostname), dry_run.
On failure after the UISP rename succeeded (for example the radio push failed), result is failed and changed shows {"uisp": true, "radio": false} so Vision can open a manual task to set the hostname. That failure also includes uisp_warning when the alias PUT returned an error that was accepted because the alias had saved.

## Safety checks

- Action routes reject a client IP that is not in ALLOWED_IPS before any UISP call
- MAC must uniquely match one device
- Infrastructure devices (AP, backhaul, gateway, etc.) are refused
- /remove-cpe still requires a matching management IP
- /reboot-cpe reboots only when MAC plus IP, strict name, or site address confirms the same CPE
- Fresh re-fetch before destructive actions on remove

## Environment variables (Render)

- UISP_TOKEN (required) — UISP NMS API token
- WEBHOOK_SECRET (required) — Shared secret Vision must send
- ALLOWED_IPS (optional) — Comma-separated IPs and CIDRs allowed to call action routes. When unset or blank, defaults to 3.142.234.165. When set, replaces that default; include 3.142.234.165 in the list to keep Vision working. See IP allowlist above.
- UISP_BASE_URL (optional) — Defaults to https://btwi.uisp.com/nms/api/v2.1
- RENAME_LOCATION_SEPARATOR (optional) — Separator between name and location for /rename-cpe. Default " - " (placeholder until finalized)
- RENAME_PUSH_HOSTNAME (optional) — true/false master switch for the /rename-cpe radio hostname push. Default true
- RENAME_HOSTNAME_AIROS_TYPES (optional) — Comma list of UISP device types that get the airOS hostname push. Default airMax
- RENAME_HOSTNAME_SPACE_CHAR (optional) — Replaces each whitespace run when building the /rename-cpe radio hostname. Default "-". Characters outside [A-Za-z0-9-_.] are still removed, so the value should be one of those. The UISP alias is not affected.

## Deployment

Build: pip install -r requirements.txt
Start: uvicorn vision_logger:app --host 0.0.0.0 --port $PORT


## Currently In Production At

Vision Cancelation Workflow
