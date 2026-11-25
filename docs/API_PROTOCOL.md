# Euryphos endpoint API protocol — current baseline

**Status:** Early implementation contract copied from the current Euryphos server handlers. Not yet versioned as a stable public API. Keep the server and agent implementations synchronized and add contract tests before release.

Base URL is the configured Euryphos server origin. All request/response bodies use JSON. Device and administrator authentication use `Authorization: Bearer <token>`.

## Endpoint enrollment

`POST /api/v1/enrollment`

Uses the shared enrollment token as the bearer credential.

Request:

```json
{
  "hostname": "workstation-01",
  "os_family": "linux",
  "os_version": "Debian GNU/Linux 13"
}
```

Response (`201 Created`):

```json
{
  "device_id": "<server-generated-id>",
  "device_token": "<one-time-issued-device-token>",
  "status": "pending_approval"
}
```

The agent must store the device ID and token securely. The server stores a token hash and requires administrator approval before device-authenticated operations succeed.

## Administrator device actions

- `POST /api/v1/devices/{id}/approve` — administrator bearer token; changes pending device to approved.
- `POST /api/v1/devices/{id}/revoke` — administrator bearer token; revokes device and clears its stored token hash.
- `GET /api/v1/devices` — administrator bearer token; lists devices.

## Heartbeat

`POST /api/v1/devices/{id}/heartbeat`

Requires the device token. The server accepts a JSON object containing optional `hostname`, `os_family`, and `os_version` fields. The agent currently sends the system metadata object.

Successful response includes:

```json
{"status":"ok","server_time":"<RFC3339 timestamp>"}
```

## Inventory upload

`POST /api/v1/devices/{id}/inventory`

Requires the device token.

Request:

```json
{
  "category": "software",
  "payload": [{"name":"example-package","version":"1.2.3","package_manager":"dpkg"}],
  "observed_at": "2026-11-24T12:00:00Z"
}
```

`category` must be non-empty and at most 80 characters. `payload` must be valid JSON. `observed_at` is an RFC3339 timestamp; the server supplies a time when omitted. Successful response: `202 Accepted` with `{"status":"accepted"}`.

## Job polling

`GET /api/v1/devices/{id}/jobs/next`

Requires the device token. The server atomically claims one queued job target for the device. When no job is waiting:

```json
{"job":null}
```

When a job is available:

```json
{
  "job": {
    "id": "<job-id>",
    "action": "inventory.refresh",
    "payload": {}
  }
}
```

The server currently accepts these action strings at job creation: `inventory.refresh`, `patch.scan`, `patch.install`, `software.install`, `software.uninstall`, `configuration.apply`, `service.control`, `device.reboot`, `device.shutdown`, and `agent.update`. This allowlist does not mean their client executors are implemented.

## Job result

`POST /api/v1/devices/{id}/jobs/{job}/result`

Requires the device token.

Request:

```json
{
  "status": "succeeded",
  "result": {"message":"Inventory refreshed"},
  "error": ""
}
```

Accepted statuses: `started`, `succeeded`, `failed`, `cancelled`. `started` is stored as `running`. Missing `result` defaults to an empty object. Successful response: `{"status":"recorded"}`.

## Administrator job operations

- `POST /api/v1/jobs` — administrator bearer token. Request contains `action`, a non-empty `device_ids` array (up to 10,000 entries), and optional JSON `payload`. Response returns `job_id`, `status`, and `target_count`.
- `GET /api/v1/jobs/{id}` — administrator bearer token. Returns job status and per-device execution state.

## Current limitations and protocol hardening required

- There is no stable protocol version negotiation yet.
- The current implementation does not define a common structured error envelope or retry/idempotency contract.
- TLS is a deployment requirement but is not terminated by this HTTP server implementation itself.
- The agent does not yet implement all job executors, robust retry/backoff, or certificate-authority configuration.
- Authentication secrets, token rotation/re-enrollment, request replay protection, and job expiry require further design and tests.
- Add shared JSON Schema/OpenAPI definitions and automated contract tests that launch the real server and execute the built agent.


## Administrator device detail and inventory history

The server also exposes the following administrator-authenticated endpoints:

- `GET /api/v1/devices/{id}` — device identity plus the latest payload and observation/receipt times for each inventory category.
- `GET /api/v1/devices/{id}/inventory/history?category=system&limit=100` — newest-first inventory snapshots. The optional `category` filter is limited to 80 characters; `limit` is 1–500 (default 100).
- History pagination uses `before_id=<snapshot-id>`; responses include `has_more` and `next_before_id`.

The server retains latest category values separately from change-history snapshots. For the system category, history comparison ignores volatile uptime/last-boot, free/available memory and disk space, and battery charge/status; current values still refresh. Repeated identical network/software scans update freshness without rewriting normalized child rows. This history is not a metrics time-series store. These endpoints return no device token or token hash. Both routes require the administrator bearer token; they are not device-token endpoints.


## Agent collection cadence

The current agent defaults to a 30-second lightweight heartbeat/job-poll interval and a 900-second full inventory interval. The full interval is configurable through the agent's local `inventory_interval_seconds` setting (values below 60 seconds are reset to the 900-second default). An `inventory.refresh` job performs and uploads the full `system`, `network`, and `software` categories before the agent reports that job as successful. GPS coordinates are not collected.


## Administrator device directory filters

`GET /api/v1/devices` supports optional query parameters:

- `q` searches hostname, FQDN, OS family/version/distribution, directory domain, and OU (maximum 200 characters).
- `status` filters to `pending`, `approved`, or `revoked`.
- `os_family` applies an exact OS-family filter (maximum 40 characters).
- `os_distribution`, `directory_domain`, and `organizational_unit` apply exact filters to normalized fields.
- `connection_state` filters to `online`, `offline`, or `never_connected` based on server-side contact timestamps.
- `sort` accepts `database_id`, `hostname`, `os_family`, `os_version`, `os_distribution`, `directory_domain`, `organizational_unit`, `manufacturer`, `model`, `status`, `last_seen`, or `created_at`.
- `direction` accepts `asc` or `desc`.
- `page` is 1-based and defaults to 1.
- `page_size` defaults to 50 and is limited to 200.

Example:

```http
GET /api/v1/devices?q=workstation&status=approved&os_family=linux&page=1&page_size=50&sort=hostname&direction=asc
```

The response includes `items`, `count` (items on this page), `total` (all matches), `page`, `page_size`, and `has_more`. Authentication remains administrator bearer-token authentication.


## Device connection presence

The Devices list and device-detail response include:

- `status`: enrollment/approval state (`pending`, `approved`, or `revoked`).
- `connection_state`: server-derived `online`, `offline`, `never_connected`, or `unknown`.
- `first_connected_at`: server timestamp of the first authenticated heartbeat or accepted inventory upload.
- `last_connected_at`: server timestamp of the most recent authenticated heartbeat or accepted inventory upload.

Connection state is not an agent assertion. The server compares the stored last-contact timestamp with its online grace threshold. The default is 90 seconds; deployments may set `EURYPHOS_ONLINE_GRACE_SECONDS` from 15 to 3600 seconds.


## Typed device inventory and directory data

The system inventory category is normalized into typed server columns for scalar device facts. Common directory fields are:

- `directory_type`: values such as `active_directory`, `ldap`, or `workgroup`.
- `directory_domain`: the domain/realm identity.
- `organizational_unit`: the OU path when available.
- `directory_site`: site metadata when exposed.

Linux agents report SSSD/realmd directory configuration where present. Windows agents report AD domain membership and attempt computer-object OU lookup when joined and permitted.

The server also materializes repeating data in child tables: `device_network_interfaces` and `installed_software`. Scalar facts remain columns on `devices`; the existing UUID `id` remains the agent-facing identifier, while `database_id` is the SQLite-generated internal integer.

## Administrator audit, groups, and duplicate endpoints

- `POST /api/v1/auth/session` checks the configured administrator bearer token and writes success/failure events.
- `GET /api/v1/audit?limit=100` returns recent audit rows. Optional filters include `event_type`, `actor_type`, `target_type`, `target_id`, and `outcome`.
- `GET /api/v1/groups`, `POST /api/v1/groups` — list/create static or dynamic machine groups. Dynamic rules support allowlisted normalized device fields and operators `eq`, `ne`, `contains`, `starts_with`, and `ends_with`; match mode is `all` or `any`.
- `GET /api/v1/groups/{id}/members` — list resolved group devices. Static groups additionally support `POST /api/v1/groups/{id}/members` and `DELETE /api/v1/groups/{id}/members/{deviceID}`.
- `GET /api/v1/devices/{id}/duplicates` — list possible duplicate candidates. Matching uses SMBIOS UUID or serial + manufacturer + model.
- `POST /api/v1/devices/{id}/merge` with `{"canonical_device_id":"<device-id>"}` — administrator-confirmed merge. Old agent credentials on the merged source continue to route to the canonical device.

These are initial operational APIs, not a complete user-management, RBAC, compliance audit, or AD inventory synchronization system.
