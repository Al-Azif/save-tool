# Save Data Service API Documentation

This document describes the HTTP API exposed by the Save Data Service. The service provides endpoints for decrypting PlayStation 4 save files, tracking job progress, and downloading results.

All requests require the `X-Api-Key` header if the server is started with `--api_key` set. When the key is empty, authentication is disabled. The endpoints `GET /api/health` and `GET /api/status` are always public and never require a key.

## Common Concepts

- **Job ID**: a 16-character hexadecimal string used to track asynchronous operations.
- **Error Responses**: JSON object with an `error` field describing what went wrong. Example:
  ```json
  { "error": "Invalid job ID" }
  ```

## Endpoints

### POST /api/decrypt

Submit a save file and sealed key for decryption. The request uses `multipart/form-data`.

**Parameters**

- `sealed_key` (file, required): 96-byte PS4 sealed key file.
- `save_file` (file, required): binary save file (minimum size 3MB).
- `open_psid` (string, optional): 32-character hex representation of an open PSID (16 bytes); the service rejects any value of a different length or containing non-hex characters. When provided the server will log the supplied value and whether it matches the digest embedded in the save header.

**Response**

- Success: `200 OK` with JSON `{ "job_id": "..." }`.
- Errors: 400 for bad input, 401 unauthorized, 503 if server busy.

After submission the server processes the job in the background. Clients should poll the status endpoint.

---

### POST /api/encrypt

Submit a ZIP archive containing the save data files to create a new encrypted save. The request uses `multipart/form-data`.

The ZIP must contain at least `sce_sys/icon0.png`, `sce_sys/keystone`, and `sce_sys/param.sfo`. The server creates a PFS image from scratch, encrypts it, generates a sealed key, and packages both into the output.

**Parameters**

- `save_file` (file, required): ZIP archive containing the save data files.
- `params` (string, optional): JSON object with encryption parameters.

**`params` Object Fields**

All fields are optional and have sensible defaults:

| Field                | Type    | Default  | Description                                                                   |
|----------------------|---------|----------|-------------------------------------------------------------------------------|
| `basic_block_size`   | integer | 32768    | PFS block size. Must be a power of two between 4096 and 131072.               |
| `format`             | integer | 1        | PFS format: 0 = 32-bit, 1 = 32-bit signed, 2 = 64-bit, 3 = 64-bit signed.     |
| `is_encrypted`       | boolean | true     | Whether the PFS image should be encrypted.                                    |
| `is_signed`          | boolean | true     | Whether the PFS header should be signed.                                      |
| `sd_key_ver`         | integer | 1        | SD key version (index into keys.json content keys). Valid range is 1..`sd_key_slots` (see `/api/status`).                           |
| `sealed_key_version` | integer | 1        | Sealed key version (index into keys.json key encryption keys). Valid range is 1..`sealed_key_slots` (see `/api/status`).                |
| `crypt_seed`         | string  | (random) | 32-character hex string (16 bytes). If empty, one is generated randomly.      |
| `open_psid`          | string  | ""       | 32-character hex string (16 bytes). Leave empty for the default zeroed value. **Ignored when `sd_key_ver` <= 2.** |
| `game_paid`          | string  | ""       | 16-character hex string (8 bytes). Game title's Program Authority ID. Leave empty for the default zeroed value. **Ignored when `sd_key_ver` <= 2.** |
| `shellui_paid`       | string  | "380000000000000F" | 16-character hex string (8 bytes). Shell UI Program Authority ID. Known values: `0000000000000000` (zeroed), `3800000000000010` (SHELLCORE), `380000000000000F` (SHELLUI, default), `3800000000000015` (NPXS21003), `3800000000000033` (SECURE UI PROCESS). **Ignored when `sd_key_ver` <= 2.** |
| `partial_idps`       | string  | ""       | 8-character hex string (4 bytes). First 4 bytes of the console IDPS written into the PFS header. Leave empty for the default zeroed value. **Ignored when `sd_key_ver` <= 2.** |
| `account_id`         | string  | ""       | 16-character hex string (8 bytes). Overrides the `ACCOUNT_ID` field in `sce_sys/param.sfo` before encryption. Leave empty to keep the value from the uploaded ZIP. |
| `copy_ctr`           | integer | 0        | Copy counter value. Must be non-negative. **Ignored when `sd_key_ver` <= 2.** |
| `num_blocks`         | integer | 0        | Minimum number of PFS image blocks. Hard minimum is 96. 0 means use the `SAVEDATA_BLOCKS` value from `sce_sys/param.sfo` in the uploaded ZIP. When non-zero, overrides `SAVEDATA_BLOCKS` in `sce_sys/param.sfo` before encryption; the value is clamped up to 96 if smaller. In either case, if the actual content requires more blocks than the specified value, `SAVEDATA_BLOCKS` is adjusted to the content-required count and the image is rebuilt automatically. |

> **Note:** When `sd_key_ver` is 1 or 2, the PFS header `info_data` block is zeroed and no auth-code block is created. Fields marked as "Ignored" above (`open_psid`, `game_paid`, `shellui_paid`, `partial_idps`, `copy_ctr`) are silently discarded by the server; the web UI disables them to make this clear.

**Response**

- Success: `200 OK` with JSON `{ "job_id": "..." }`.
- Errors: 400 for bad input (missing required files, invalid params), 503 if server busy, 401 unauthorized.

The job is processed asynchronously; poll the status endpoint as described below. The output is a ZIP containing the encrypted save data and sealed key bin.

---

### GET /api/job/{jobId}

Check progress of a job.

**Path Parameters**

- `jobId` (string): 16-char hex job ID.

**Response JSON Fields**

- `status`: `running`, `complete`, or `error`
- `progress`: integer 0-100
- `error`: present if status is `error`
- `logs`: array of `{ message, level }` entries since last poll
- `download_url`: included when job complete
- `files`: list of `{ name, size }` in output
- metadata: `account_id`, `title_id`, `game_title`

Errors: 400 for invalid ID, 404 if not found, 401 if unauthorized.

---

### GET /api/download/{jobId}

Download the job result. Returns a ZIP archive containing the output files.

**Response**

- `200 OK` with file response and appropriate `Content-Disposition` header giving a sanitized basename.

Return codes similar to status endpoint; additional 500 if the result file is missing.

---

### GET /api/download-file/{jobId}?file=<filename>

Download an individual file from a decrypted output directory.

**Query Parameter**

- `file`: relative path of the file within the job directory.

The server performs path normalization to prevent traversal attacks.

Errors: 400 for missing/invalid filename, 404 if file not found.

---

### GET /api/auth

Validates the API key. Requires the `X-Api-Key` header when authentication is enabled.

```json
{ "status": "ok" }
```

- `200 OK` - key is valid (or auth is disabled).
- `401 Unauthorized` - key is missing or incorrect.

Used by `auth.html` to confirm a key before redirecting to the main tool. Also used by `app.js` to cache a validated key for the current session.

---

### GET /api/health

Returns a basic liveness check. **This endpoint is public and never requires an API key**, making it safe to expose to load-balancers and monitoring probes.

```json
{ "status":"ok" }
```

---

### GET /api/status

Returns a JSON snapshot of server configuration and runtime statistics. **This endpoint is public and never requires an API key.**

```json
{
  "version": "1.0.0",
  "build_date": "Jan  1 2026",
  "uptime_seconds": 3600,
  "threads": 4,
  "total_jobs": 10,
  "running_jobs": 1,
  "available_jobs": 31,
  "completed_jobs": 8,
  "failed_jobs": 1,
  "sd_key_slots": 2,
  "sealed_key_slots": 1,
  "max_upload_mb": 512,
  "job_ttl_minutes": 30
}
```

---

## Usage Notes

- Poll `status` at a reasonable interval (e.g. 1-2 seconds) until `status` becomes `complete` or `error`.
- After completion clients may use `download` or `download-file` to fetch output.
- Jobs are automatically cleaned up after `--job_ttl_minutes`, set server side, of inactivity.
- The service enforces a maximum of 32 concurrent jobs per controller instance; additional submissions return `503`.

## Examples

```bash
# Decrypt a save file
curl -F sealed_key=@sk.bin -F save_file=@save.bin -F open_psid=0123456789abcdef0123456789abcdef -H "X-Api-Key: secret" https://host/api/decrypt
```

```bash
# Encrypt a new save from a ZIP of files
curl -F save_file=@save_files.zip -F 'params={"format":3,"basic_block_size":65536}' -H "X-Api-Key: secret" https://host/api/encrypt
```

```bash
# Check job status
curl -H "X-Api-Key: secret" https://host/api/job/012345abcdef6789
```

The above outputs JSON suitable for automating workflows.
