/* File:            app.js
 * Summary:         Client-side application logic for the PS4 Save Data Tool
 *                  web UI.
 * Description:     This script drives every interactive element on the page:
 *                  mode switching (decrypt / encrypt), file selection and
 *                  validation, API communication (job submission, polling,
 *                  download), and all UI state updates (status badges,
 *                  logging, progress bars, result panels, game-info display).
 * Responsibilities:
 *   - Per-mode state: Decrypt and encrypt each maintain independent state
 *     objects (modeState) so switching modes never clobbers an in-flight job
 *     or its results.
 *   - Recursive-timeout polling: After a job is submitted the client polls
 *     `/api/job/<id>` using setTimeout (not setInterval) to avoid overlapping
 *     requests. A failure counter gives up after MAX_POLL_FAILURES consecutive
 *     errors.
 *   - DOM caching: Frequently accessed elements (log panels, status badges,
 *     result areas) are cached on first access so polling and logging hot-
 *     paths avoid repeated getElementById calls.
 *   - Blob URL lifecycle: The game icon creates a Blob URL that must be
 *     explicitly revoked to avoid memory leaks. setGameIcon() handles
 *     creation, display, and revocation in one place.
 *   - Auth caching: A single successful /api/auth round-trip proves the API
 *     key is valid; subsequent submissions skip the check until the user edits
 *     the key field.
 * Notes:           API endpoints consumed:
 *                  - POST /api/decrypt (decrypt with sealed key)
 *                  - POST /api/encrypt (encrypt, create sealed key)
 *                  - GET  /api/job/<id> (poll job progress / logs)
 *                  - GET  /api/download/<id> (download result)
 *                  - GET  /api/download-file/<id>?file=<name> (download a
 *                    single extracted file)
 *                  - GET  /api/auth (validate the API key)
 *                  - GET  /api/health (health check, always 200; public, no
 *                    auth required)
 *                  - GET  /api/status (server config and runtime statistics;
 *                    public, no auth required)
 *                  Vanilla ES2020 JavaScript, no build step or bundler
 *                  required. Loaded with "defer" in `index.html` so the DOM is
 *                  guaranteed to exist before any code executes.
 */

'use strict';

// ============================================================================
// STATE
//
// Per-mode state objects, global flags, and configuration constants.
// ============================================================================

/** @type {string} Currently active UI mode ("decrypt" or "encrypt"). */
let currentMode = 'decrypt';

/** @type {boolean} Whether the advanced parameters panel is open. */
let advancedOpen = false;

/** @type {boolean} Whether the API key has passed a `/api/auth` check this session. */
let authValidated = false;

/**
 * sessionStorage key shared with status.js so the API key persists across page
 * navigations between index.html and status.html.
 * @type {string}
 */
const KEY_STORAGE_KEY = 'ps4-status-api-key';

/**
 * Maximum upload body size reported by the server (bytes).
 * Fetched from `/api/status` during `populateServerData()`.
 * Falls back to 0, meaning "unknown / skip check".
 * @type {number}
 */
let serverMaxUploadBytes = 0;

/** @type {number} Maximum consecutive polling failures before giving up. */
const MAX_POLL_FAILURES = 10;

/** @type {number} Milliseconds between status polls (recursive timeout pattern prevents overlaps). */
const POLL_INTERVAL = 1500;

/**
 * Independent state for each mode so decrypt and encrypt never interfere.
 *
 * Each entry tracks the active job ID, poll timer handle, result blob, abort
 * controller, failure counter, download URL, and game metadata extracted from
 * the completed job.
 *
 * @type {Object.<string, {jobId: ?string, pollTimer: ?number, resultBlob: ?Blob,
 *   abortCtrl: ?AbortController, pollFailures: number, downloadUrl: ?string,
 *   account_id: ?string, title_id: ?string, game_title: ?string}>}
 */
const modeState = {
  decrypt: {
    jobId: null,
    pollTimer: null,
    resultBlob: null,
    abortCtrl: null,
    pollFailures: 0,
    downloadUrl: null,
    account_id: null,
    title_id: null,
    game_title: null,
  },
  encrypt: {
    jobId: null,
    pollTimer: null,
    resultBlob: null,
    abortCtrl: null,
    pollFailures: 0,
    downloadUrl: null,
    account_id: null,
    title_id: null,
    game_title: null,
  },
};

/**
 * Resolve an optional mode parameter to a concrete value.
 *
 * Many helpers accept a `mode` argument that defaults to the current UI mode.
 * A single normalisation function keeps the fallback consistent and makes
 * callers easier to read.
 *
 * @param {string} [mode] - Mode string, or falsy to use `currentMode`.
 * @returns {string} The resolved mode ("decrypt" or "encrypt").
 */
function normMode(mode) {
  return mode || currentMode;
}

/**
 * Shorthand accessor for the per-mode state object.
 *
 * @param {string} [mode] - Mode to look up (defaults to current).
 * @returns {Object} The `modeState` entry for the given mode.
 */
function S(mode) { return modeState[normMode(mode)]; }

// ============================================================================
// GAME ICON URL HANDLING
//
// Blob URL lifecycle management for the game icon image element.
// ============================================================================

/**
 * Tracks the current Blob URL assigned to the game-icon <img> element.
 * Must be revoked before creating a new one to prevent memory leaks.
 * @type {?string}
 */
let currentIconUrl = null;

/**
 * Display a game icon from a Blob, or hide the icon if `blob` is null.
 *
 * Revokes any previously created Blob URL before assigning a new one so the
 * browser can release the underlying data.
 *
 * @param {?Blob} blob - Image data to display, or null to clear.
 */
function setGameIcon(blob) {
  // Revoke the previous URL to avoid a memory leak.
  if (currentIconUrl) {
    URL.revokeObjectURL(currentIconUrl);
    currentIconUrl = null;
  }
  const iconImg = els.gameIconDecrypt;
  if (blob) {
    currentIconUrl = URL.createObjectURL(blob);
    iconImg.src = currentIconUrl;
    iconImg.style.display = 'block';
  } else {
    iconImg.style.display = 'none';
  }
}

// ============================================================================
// API HELPERS
//
// HTTP wrappers that attach the API key header, handle errors, and parse
// Content-Disposition for server-suggested filenames.
//
// `AuthError` is thrown when a request receives a 401 response. The caller can
// use this to abort further processing; `fetchWithAuth` itself also redirects
// the browser to `/auth.html` so the user can re-login.
// ============================================================================

/** @type {string} Base URL for the Drogon REST API. */
const API_BASE = window.location.origin + '/api';

// Error subclass used by fetchWithAuth so callers can distinguish auth
// failures from other network errors.
class AuthError extends Error {
  constructor(message) {
    super(message);
    this.name = 'AuthError';
  }
}

/** @type {string} URL for the server status endpoint. */
const API_STATUS = window.location.origin + '/api/status';

/**
 * Build an authorization header object from the API key input field.
 *
 * @returns {Object.<string, string>} Headers object - empty if no key is set.
 */
function getAuthHeaders() {
  // API key is stored in sessionStorage by the auth page. If the value is
  // empty the server may either be configured with no auth or the client will
  // receive a 401 and be redirected back to `/auth.html`.
  const key = sessionStorage.getItem(KEY_STORAGE_KEY) || '';
  return key ? { 'X-Api-Key': key } : {};
}

/**
 * Wrapper around `fetch` that injects the API key header and converts HTTP 401
 * responses into thrown errors for uniform handling.
 *
 * @param {string}         url          - Request URL.
 * @param {RequestInit}    [options={}] - Standard fetch options.
 * @returns {Promise<Response>} The fetch response.
 * @throws {Error} If the server returns 401 Unauthorized.
 */
async function fetchWithAuth(url, options = {}) {
  options.headers = Object.assign({}, options.headers || {}, getAuthHeaders());
  const resp = await fetch(url, options);
  if (resp.status === 401) {
    window.location.replace('/auth');
    throw new AuthError('Unauthorized - API key missing or incorrect');
  }
  return resp;
}

/**
 * Validate the API key by hitting the `/api/auth` endpoint once per session.
 *
 * The key value is read from sessionStorage. A successful response is cached
 * via `authValidated` so the network round-trip is only performed once per
 * page load.
 *
 * @returns {Promise<void>}
 * @throws {Error} Propagates fetch / 401 errors from `fetchWithAuth`.
 *
 * Note: if the API reports 401 the underlying `fetchWithAuth` helper will
 * redirect the browser to `/auth.html` before throwing an `AuthError`.
 */
async function ensureAuth() {
  if (authValidated) {
    return;
  }
  await fetchWithAuth(window.location.origin + '/api/auth', { method: 'GET' });
  authValidated = true;
  populateServerData();
}

/**
 * Download a URL (blob) while honouring the API key header.
 *
 * Parses the `Content-Disposition` header for a server-suggested filename
 * (supporting both plain `filename="..."` and RFC 5987 `filename*=UTF-8''...`
 * forms). Falls back to `defaultName` if the header is absent or unparseable.
 *
 * Creates a temporary <a> element, triggers a click, then cleans up.
 *
 * @param {string} url         - Absolute or relative URL to fetch.
 * @param {string} defaultName - Fallback filename if the server header is missing.
 * @returns {Promise<void>}
 * @throws {Error} On non-OK responses (with body text appended when available).
 */
async function downloadUrlWithAuth(url, defaultName) {
  const resp = await fetchWithAuth(url);
  if (!resp.ok) {
    // 503 gets a friendlier message, mirroring the upload handler.
    if (resp.status === 503) {
      throw new Error('Server is busy; please try again in a moment.');
    }

    let errBody = '';
    try {
      errBody = await resp.text();
    } catch (_) {
      // Ignore failures reading the body.
    }
    const suffix = errBody ? (': ' + errBody) : '';
    throw new Error('Download failed (HTTP ' + resp.status + suffix + ')');
  }

  // --- Parse Content-Disposition for the preferred filename -------------
  // The header may look like:
  //   attachment; filename="01234567_TID_savedata.zip"
  // or with RFC 5987 encoding:
  //   attachment; filename*=UTF-8''01234567_TID_savedata.zip
  let filename = defaultName;
  const cd = resp.headers.get('Content-Disposition');
  if (cd) {
    // Try the RFC 5987 form first (filename*=).
    let m = /filename\*=UTF-8''([^;]+)/i.exec(cd);
    if (!m) {
      m = /filename="?([^";]+)"?/i.exec(cd);
    }
    if (m) {
      try {
        filename = decodeURIComponent(m[1]);
      } catch (_) {
        filename = m[1];
      }
    }
  }

  // Trigger the browser's Save-As dialog via a temporary anchor element.
  const blob = await resp.blob();
  const dlUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = dlUrl;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(dlUrl);
}

/**
 * Download a single file from a completed job, attaching the API key.
 *
 * @param {string} jobId    - Server-assigned job identifier.
 * @param {string} fileName - Name of the file within the job's output.
 * @param {string} [mode]   - Mode context for log messages.
 * @returns {Promise<void>}
 */
async function downloadFileWithAuth(jobId, fileName, mode) {
  const url = API_BASE + '/download-file/' + jobId + '?file=' + encodeURIComponent(fileName);
  try {
    await downloadUrlWithAuth(url, fileName);
    log('Download started.', 'success', mode);
  } catch (err) {
    log('Error: ' + err.message, 'error', mode);
  }
}

// ============================================================================
// VALIDATION CONSTANTS
//
// Size thresholds used for client-side file validation.
// ============================================================================

/** @type {number} Sealed key files must be exactly this many bytes. */
const SEALED_KEY_SIZE = 96;

/** @type {number} Hard lower bound on the number of PFS image blocks. */
const MIN_BLOCKS = 96;

/** @type {number} PFS block size in bytes (32 KiB). */
const PFS_BLOCK_SIZE = 32768;

/**
 * Minimum save-data file size: ~3 MiB (3,145,728 bytes).
 * @type {number}
 */
const MIN_SAVE_SIZE = MIN_BLOCKS * PFS_BLOCK_SIZE;

// ============================================================================
// RUN BUTTON STATE
//
// Recomputes whether the Run button should be enabled after every input
// change, so the button is only clickable when all required fields pass basic
// validation.
// ============================================================================

/**
 * Enable or disable the Run button based on the current input state.
 *
 * Called after every file selection, mode switch, or input change. If a job is
 * already running the button stays disabled regardless of input validity to
 * prevent double-submissions.
 */
function updateRunButtonState() {
  // Keep the button disabled while a job is still running. Previously we
  // simply checked for `s.jobId`, but that value remains set even after a job
  // completes. If the user selects an invalid file and then fixes it,
  // `updateRunButtonState` would bail out early and leave the Run button
  // disabled if a prior job had populated `jobId`. The root problem manifested
  // exactly when an invalid selection was followed by a valid one.
  //
  // Instead we require both a jobId *and* an active poll timer. once polling
  // stops the guard is ignored (and we also clear `jobId` when jobs terminate
  // to keep the state clean).
  const s = S();
  if (s.jobId && s.pollTimer) {
    setRunDisabled(true);
    return;
  }

  let enabled = true;

  if (currentMode === 'decrypt') {
    // Sealed key must exist and be exactly 96 bytes.
    const sealedKey = $id('input-sealedkey').files[0];
    if (!sealedKey || sealedKey.size !== SEALED_KEY_SIZE) {
      enabled = false;
    }

    // Save file must exist and meet the minimum size threshold.
    const saveFile = $id('input-save').files[0];
    if (!saveFile || saveFile.size < MIN_SAVE_SIZE) {
      enabled = false;
    }

    // PSID is optional, but when provided it must be exactly 32 hex characters
    // (16 bytes). This mirrors the server-side requirement and helps catch
    // mistakes before hitting the network.
    const psidInput = $id('input-psid');
    const psid = psidInput.value.trim();
    if (psid && !/^[0-9a-fA-F]{32}$/.test(psid)) {
      enabled = false;
      _markTextInvalid(psidInput);
    } else {
      _clearTextInvalid(psidInput);
    }
  }

  if (currentMode === 'encrypt') {
    // Save files ZIP is mandatory for from-scratch encryption.
    const saveZip = $id('input-save-zip').files[0];
    if (!saveZip) {
      enabled = false;
    }

    // Advanced fields are optional, but if the user has opened the panel and
    // entered values they must still be valid. Invalid fields are highlighted
    // with the same red tint used on the decrypt page. We perform the same
    // checks as `getAdvancedOverrides` without logging; any failure simply
    // keeps the Run button disabled.
    function validateText(id, regex) {
      const input = $id(id);
      if (!input) {
        return true;
      }
      const val = input.value.trim();
      if (val && !regex.test(val)) {
        enabled = false;
        _markTextInvalid(input);
        return false;
      }
      _clearTextInvalid(input);
      return true;
    }

    validateText('adv-crypt-seed', /^[0-9a-fA-F]{32}$/);
    // Skip validation for version-3+-only fields when they are disabled; their
    // values will not be sent to the backend.
    const sdVerForValidation = parseInt(($id('adv-sd-key-ver') || {}).value, 10) || 1;
    if (sdVerForValidation > 2) {
      validateText('adv-open-psid', /^[0-9a-fA-F]{32}$/);
      validateText('adv-game-paid', /^[0-9a-fA-F]{16}$/);
      validateText('adv-partial-idps', /^[0-9a-fA-F]{8}$/);
    }
    validateText('adv-account-id', /^[0-9a-fA-F]{16}$/);

    // Numeric overrides (copy counter and num blocks) must parse to non-
    // negative integers. An empty string is treated as zero/"use default",
    // which is acceptable.
    // Copy counter is version-3+-only; skip validation when disabled.
    const copyCtrInput = $id('adv-copy-ctr');
    if (copyCtrInput && sdVerForValidation > 2) {
      const raw = copyCtrInput.value.trim();
      if (raw !== '') {
        const n = parseInt(raw, 10);
        if (Number.isNaN(n) || n < 0) {
          enabled = false;
          _markTextInvalid(copyCtrInput);
        } else {
          _clearTextInvalid(copyCtrInput);
        }
      } else {
        _clearTextInvalid(copyCtrInput);
      }
    } else if (copyCtrInput) {
      _clearTextInvalid(copyCtrInput);
    }

    const numBlocksInput = $id('adv-num-blocks');
    if (numBlocksInput) {
      const raw = numBlocksInput.value.trim();
      if (raw !== '' && raw !== '0') {
        const n = parseInt(raw, 10);
        if (Number.isNaN(n) || !Number.isFinite(n) || n < 0) {
          enabled = false;
          _markTextInvalid(numBlocksInput);
        } else {
          _clearTextInvalid(numBlocksInput);
        }
      } else {
        _clearTextInvalid(numBlocksInput);
      }
    }
  }

  setRunDisabled(!enabled);
}

// ============================================================================
// DOM CACHING
//
// Frequently accessed elements cached at script evaluation time (the `defer`
// attribute guarantees the DOM exists).
// ============================================================================

/**
 * Shorthand for `document.getElementById`, bound once to avoid property
 * lookups on repeated calls.
 *
 * @param {string} id - Element ID.
 * @returns {?HTMLElement}
 */
const $id = document.getElementById.bind(document);

/**
 * Cache of frequently accessed DOM elements. Avoids repeated `getElementById`
 * calls in hot code paths such as polling loops, logging, and async callbacks.
 *
 * @type {Object.<string, HTMLElement>}
 */
const els = {
  runBtn: $id('btn-run'),
  runLabel: $id('btn-run-label'),
  progressBar: $id('progress-bar'),
  progressContainer: $id('progress-container'),
  gameIconDecrypt: $id('game-icon-decrypt'),
  infoCardDecrypt: $id('card-info-decrypt'),
  gameTitleDecrypt: $id('game-title-decrypt'),
  titleIdDecrypt: $id('title-id-decrypt'),
  accountIdDecrypt: $id('account-id-decrypt'),
};

/**
 * Static NodeList of mode-tab buttons, cached so `setMode` doesn't call
 * `querySelectorAll` on every invocation.
 * @type {NodeList}
 */
const _modeTabButtons = document.querySelectorAll('.mode-tabs button');

/**
 * Centralised helper to enable or disable the Run button.
 * @param {boolean} disabled - True to disable.
 */
function setRunDisabled(disabled) { els.runBtn.disabled = disabled; }

// ============================================================================
// DROP-TARGET HELPERS
//
// Visual-state management for file-drop zones (invalid / drag-invalid classes)
// and bulk enable/disable during a running job.
// ============================================================================

/**
 * Find the `.file-drop` ancestor of a given `<input>` element.
 * @param {HTMLInputElement} input
 * @returns {?HTMLElement}
 */
function _getDropForInput(input) {
  return input.closest('.file-drop');
}

// Helpers for marking non-file inputs invalid --------------------------------
function _markTextInvalid(input) {
  const fg = input.closest('.form-group');
  if (fg) fg.classList.add('invalid');
}
function _clearTextInvalid(input) {
  const fg = input.closest('.form-group');
  if (fg) fg.classList.remove('invalid');
}

/**
 * Remove the invalid / drag-invalid visual indicator from a drop zone.
 * @param {HTMLInputElement} input
 */
function _clearDropInvalid(input) {
  const drop = _getDropForInput(input);
  if (drop) {
    drop.classList.remove('invalid');
    drop.classList.remove('drag-invalid');
  }
}

/**
 * Mark a drop zone as invalid (red border / tint).
 * @param {HTMLInputElement} input
 */
function _markDropInvalid(input) {
  const drop = _getDropForInput(input);
  if (drop) drop.classList.add('invalid');
}

/**
 * Static NodeList of all `<input type="file">` elements, queried once.
 * @type {NodeList}
 */
const _fileInputs = document.querySelectorAll('input[type="file"]');

/**
 * Enable or disable every file input and its parent drop zone.
 *
 * Called when a job starts (disable) and when a job completes, errors out, or
 * the form is reset (enable).
 *
 * @param {boolean} disabled - True to disable all file inputs.
 */
function setFileInputsDisabled(disabled) {
  _fileInputs.forEach(i => {
    i.disabled = disabled;
    const drop = _getDropForInput(i);
    if (drop) {
      drop.classList.toggle('disabled', disabled);
      if (disabled) {
        drop.classList.remove('drag-over', 'drag-invalid');
      }
    }
  });
}

// ============================================================================
// DOM-CONTENT-LOADED INITIALISATION
//
// Resets the form, wires up all event handlers, and sets the initial mode.
// Runs once when the deferred script evaluates.
// ============================================================================

// Some browsers restore <input type="file"> values from the back/forward cache
// or after a refresh; calling resetForm() on DOMContentLoaded ensures the
// inputs and name labels are truly empty.
document.addEventListener('DOMContentLoaded', async () => {
  // First thing: make sure we are authenticated. The API key is kept in
  // sessionStorage by `auth.html`; if the key is missing or invalid we bounce
  // the user over to the auth page. Any error (including network issues) is
  // treated as a sign that authentication must be re-performed.
  try {
    await ensureAuth();
  } catch (_) {
    window.location.replace('/auth');
    return;
  }

  // Reset state and wire up UI event handlers in one place. Perform an initial
  // reset without spamming the log; the placeholder text in the HTML should
  // remain visible until the user performs an action.
  resetForm(true);
  setMode(currentMode);

  // --- Primary buttons ------------------------------------------------------
  els.runBtn.addEventListener('click', runAction);
  // Wrap the handler so the event object isn't passed as the "suppressLog"
  // argument
  $id('btn-reset').addEventListener('click', () => resetForm());

  // --- Mode tab switching ---------------------------------------------------
  _modeTabButtons.forEach(btn => {
    btn.addEventListener('click', () => setMode(btn.dataset.mode));
  });

  // --- File inputs ----------------------------------------------------------
  $id('input-sealedkey').addEventListener('change', e => {
    onFileSelect(e.target, 'sealedkey-file-name');
    validateSealedKey();
    updateRunButtonState();
  });
  $id('input-save-zip').addEventListener('change', e => {
    onFileSelect(e.target, 'save-zip-file-name');
    updateRunButtonState();
  });
  $id('input-save').addEventListener('change', e => {
    onFileSelect(e.target, 'save-file-name');
    validateSaveFile();
    updateRunButtonState();
  });

  // --- PSID input -----------------------------------------------------------
  // Validation depends on the value but there was no listener, meaning
  // correcting an invalid PSID wouldn't immediately re-enable the Run button.
  // Add an `input` handler to recompute the state on the fly.
  const psidInput = $id('input-psid');
  if (psidInput) {
    psidInput.addEventListener('input', updateRunButtonState);
  }

  // --- Advanced inputs ------------------------------------------------------
  // All text/number fields in the advanced panel must trigger revalidation as
  // the user types. They are optional but may still be marked invalid and
  // should disable the Run button if so.
  [
    'adv-crypt-seed',
    'adv-open-psid',
    'adv-game-paid',
    'adv-partial-idps',
    'adv-account-id',
    'adv-copy-ctr',
    'adv-num-blocks'
  ].forEach(id => {
    const el = $id(id);
    if (el) {
      el.addEventListener('input', updateRunButtonState);
    }
  });

  // --- Save Data Version change handler -------------------------------------
  // When the version dropdown changes, enable/disable fields that are only
  // meaningful for sd_key_ver > 2 and revalidate the Run button.
  const sdKeyVerSel = $id('adv-sd-key-ver');
  if (sdKeyVerSel) {
    sdKeyVerSel.addEventListener('change', () => {
      updateVersionDependentFields();
      updateRunButtonState();
    });
  }

  // --- Advanced panel toggle ------------------------------------------------
  $id('adv-toggle').addEventListener('click', () => {
    toggleAdvanced();
    // Recalc in case opening/closing reveals invalid values
    updateRunButtonState();
  });

  // --- Toggle labels (clicking label toggles checkbox) ----------------------
  document.querySelectorAll('.toggle-label').forEach(el => {
    el.addEventListener('click', () => {
      const cb = el.previousElementSibling.querySelector('input[type="checkbox"]');
      if (cb) cb.click();
    });
  });

  // --- Download buttons -----------------------------------------------------
  $id('btn-download-decrypt').addEventListener('click', downloadResult);
  $id('btn-download-encrypt').addEventListener('click', downloadResult);
});

// ============================================================================
// MODE SWITCHING
//
// Toggles <body> class, updates the Run button label, and collapses the
// advanced panel when leaving encrypt mode.
// ============================================================================

/**
 * Switch the UI between decrypt and encrypt modes.
 *
 * Updates the body class (`mode-decrypt` / `mode-encrypt`), highlights the
 * active tab, and relabels the Run button.
 *
 * @param {string} mode - Target mode ("decrypt" or "encrypt").
 */
function setMode(mode) {
  const prevMode = currentMode;
  currentMode = mode;
  document.body.className = 'mode-' + mode;
  _modeTabButtons.forEach(b => {
    b.classList.toggle('active', b.dataset.mode === mode);
  });
  // Use textContent with a Unicode arrow instead of innerHTML to avoid reflow.
  els.runLabel.textContent = mode === 'decrypt' ? '\u25B6 Decrypt' : '\u25B6 Encrypt';

  // Collapse the advanced panel when leaving encrypt mode so stale values
  // don't linger.
  if (prevMode === 'encrypt' && mode !== 'encrypt' && advancedOpen) {
    toggleAdvanced();
  }

  updateRunButtonState();
}

// ============================================================================
// ADVANCED PANEL
//
// Collapsible panel (encrypt mode only) for overriding advanced parameters
// such as key versions, block size, etc.
// ============================================================================

/**
 * Toggle the advanced options panel open or closed.
 *
 * Adds/removes the `.open` class on both the toggle button (for the chevron
 * rotation) and the body container.
 */
function toggleAdvanced() {
  advancedOpen = !advancedOpen;
  $id('adv-toggle').classList.toggle('open', advancedOpen);
  $id('adv-body').classList.toggle('open', advancedOpen);
  // Refresh version dropdowns whenever the panel is opened so they always
  // reflect the current key-store state (including after the API key is set).
  if (advancedOpen) {
    populateServerData();
  }
}

/**
 * Fetch `/api/status` and populate the Save Data Version and Sealed Key
 * Version <select> dropdowns with options 1..N, where N is the number of
 * configured key slots returned by the server.
 *
 * Silently falls back to a single option of "1" when the request fails (e.g.
 * no server running during local development).
 *
 * @returns {Promise<void>}
 */
async function populateServerData() {
  const sdSel = $id('adv-sd-key-ver');
  const skSel = $id('adv-sealed-key-ver');
  if (!sdSel || !skSel) {
    return;
  }

  let sdVersions = [1];
  let skVersions = [1];

  try {
    const resp = await fetchWithAuth(API_STATUS, { method: 'GET' });
    if (resp.ok) {
      const d = await resp.json();
      // Prefer the explicit version arrays returned by the server (which carry
      // the actual key-slot numbers, e.g. [1, 4, 5]).  Fall back to a 1..N
      // sequence derived from the slot count for older server builds.
      if (Array.isArray(d.sd_key_versions) && d.sd_key_versions.length > 0) {
        sdVersions = d.sd_key_versions.map(Number).filter(v => v > 0).sort((a, b) => a - b);
      } else {
        const count = Math.max(1, parseInt(d.sd_key_slots ?? 1, 10) || 1);
        sdVersions = Array.from({ length: count }, (_, i) => i + 1);
      }

      if (Array.isArray(d.sealed_key_versions) && d.sealed_key_versions.length > 0) {
        skVersions = d.sealed_key_versions.map(Number).filter(v => v > 0).sort((a, b) => a - b);
      } else {
        const count = Math.max(1, parseInt(d.sealed_key_slots ?? 1, 10) || 1);
        skVersions = Array.from({ length: count }, (_, i) => i + 1);
      }

      // Cache the server's max upload size for client-side validation.
      const maxMb = parseInt(d.max_upload_mb ?? 0, 10) || 0;
      if (maxMb > 0) {
        serverMaxUploadBytes = maxMb * 1024 * 1024;
      }
    }
  } catch (_) {
    // Fall back to a single version-1 slot when the status endpoint is unreachable.
  }

  /**
   * Returns the best default version to select from a sorted array of available
   * versions, optionally preferring a specific target version (e.g. to match the
   * SD key version for the sealed-key dropdown).
   *
   * Selection priority (versions is assumed sorted ascending):
   *   1. If `matchVersion` is supplied and present in the array, use it.
   *   2. Otherwise pick the lowest version >= 3 (closest to 3 from above or equal).
   *   3. If no version >= 3 exists, pick the lowest available.
   *
   * @param {number[]} versions     Sorted array of available version numbers.
   * @param {number}   [matchVersion]  Version to try to match (e.g. SD version).
   * @returns {number}
   */
  function bestVersion(versions, matchVersion) {
    if (matchVersion !== undefined && versions.includes(matchVersion)) {
      return matchVersion;
    }
    // Lowest version >= 3.
    const atLeastThree = versions.find(v => v >= 3);
    if (atLeastThree !== undefined) {
      return atLeastThree;
    }
    // Nothing >= 3: use the lowest available.
    return versions[0];
  }

  // Rebuild the <select> from the given array of actual version numbers.
  // On the first call (data-populated absent) the chosen default is applied
  // rather than restoring the static HTML placeholder "1".  Subsequent calls
  // honour the existing user selection so user changes are not clobbered when
  // the panel is reopened.
  function rebuildSelect(sel, versions, chosenDefault) {
    const alreadyPopulated = sel.dataset.populated === 'true';
    const prev = alreadyPopulated ? parseInt(sel.value, 10) : null;
    sel.innerHTML = '';
    for (const ver of versions) {
      const opt = document.createElement('option');
      opt.value = String(ver);
      opt.textContent = String(ver);
      sel.appendChild(opt);
    }
    if (prev !== null && versions.includes(prev)) {
      // Restore a previously user-visible selection if still valid.
      sel.value = String(prev);
    } else {
      sel.value = String(chosenDefault);
    }
    sel.dataset.populated = 'true';
  }

  const sdDefault = bestVersion(sdVersions);
  const skDefault = bestVersion(skVersions, sdDefault);
  rebuildSelect(sdSel, sdVersions, sdDefault);
  rebuildSelect(skSel, skVersions, skDefault);

  // Refresh the disabled state of version-dependent fields after the dropdown
  // options are rebuilt (the selected version may have changed).
  updateVersionDependentFields();
}

// ============================================================================
// VERSION-DEPENDENT FIELD MANAGEMENT
//
// Fields that only apply to sd_key_ver > 2 are disabled (greyed out) when the
// user selects version 1 or 2. This prevents confusion and ensures unused
// values are not submitted to the backend.
// ============================================================================

/**
 * IDs of advanced-panel fields that are only meaningful when the Save Data
 * Version (sd_key_ver) is 3 or higher. For versions 1 and 2 the PFS header's
 * info_data block is zeroed, there is no auth-code block, and the header
 * bottom signature is unused.
 *
 * @type {string[]}
 */
const VERSION_3_ONLY_FIELDS = [
  'adv-open-psid',
  'adv-partial-idps',
  'adv-game-paid',
  'adv-shellui-paid',
  'adv-copy-ctr',
];

/**
 * Default values for version-3+-only fields, used to reset them when the user
 * switches to sd_key_ver <= 2.
 *
 * @type {Object.<string, string>}
 */
const VERSION_3_DEFAULTS = {
  'adv-open-psid': '',
  'adv-partial-idps': '',
  'adv-game-paid': '',
  'adv-shellui-paid': '380000000000000F',
  'adv-copy-ctr': '0',
};

/**
 * Enable or disable version-3+-only fields based on the current Save Data
 * Version selection.
 *
 * When sd_key_ver <= 2 the fields are disabled, reset to their defaults, and
 * their parent `.form-group` receives a `version-disabled` class for stronger
 * visual feedback. When sd_key_ver >= 3 they are re-enabled.
 */
function updateVersionDependentFields() {
  const sdVer = parseInt(($id('adv-sd-key-ver') || {}).value, 10) || 1;
  const disable = sdVer <= 2;

  VERSION_3_ONLY_FIELDS.forEach(id => {
    const el = $id(id);
    if (el) {
      el.disabled = disable;
      // Reset to default and clear validation styling when disabling.
      if (disable) {
        el.value = VERSION_3_DEFAULTS[id] ?? '';
        _clearTextInvalid(el);
      }
      // Toggle a class on the parent .form-group for visual treatment.
      const fg = el.closest('.form-group');
      if (fg) {
        fg.classList.toggle('version-disabled', disable);
      }
    }
  });
}

/**
 * Reset every advanced-panel field to its default value.
 *
 * Resets selects to the preferred defaults, checks both flag toggles, and
 * clears optional fields.
 */
function clearAdvancedFields() {
  $id('adv-is-encrypted').checked = true;
  $id('adv-is-signed').checked = true;
  $id('adv-pfs-format').value = '1';
  $id('adv-block-size').value = PFS_BLOCK_SIZE;
  $id('adv-crypt-seed').value = '';
  $id('adv-open-psid').value = '';
  $id('adv-game-paid').value = '';
  $id('adv-shellui-paid').value = '380000000000000F';
  $id('adv-partial-idps').value = '';
  $id('adv-account-id').value = '';
  $id('adv-copy-ctr').value = '0';
  $id('adv-num-blocks').value = '0';
  // Re-populate and reset version dropdowns to their defaults (max available).
  // Clear the populated flag so populateServerData() applies the preferred
  // default (version 3 when available) rather than restoring the old value.
  const sdSel = $id('adv-sd-key-ver');
  const skSel = $id('adv-sealed-key-ver');
  if (sdSel) {
    delete sdSel.dataset.populated;
  }
  if (skSel) {
    delete skSel.dataset.populated;

  }
  populateServerData();
  // Refresh disabled state of version-dependent fields after reset.
  updateVersionDependentFields();
}

/**
 * Collect and validate the parameters from the advanced panel.
 *
 * Returns `false` if validation fails (an error is logged), or a params object
 * ready to be JSON-stringified and appended to the upload FormData.
 *
 * Validation rules:
 *   - Hex fields must contain an even number of hex characters.
 *   - Numeric fields must parse to integers within their legal ranges.
 *   - Crypt seed, if provided, must be exactly 32 hex chars (16 bytes).
 *
 * @returns {Object|false} Params object or false on error.
 */
function getAdvancedOverrides() {
  // --- Determine version early so we can skip version-3+-only fields --------
  const sd_key_ver = parseInt($id('adv-sd-key-ver').value, 10) || 1;
  const isV3Plus = sd_key_ver > 2;

  // --- Validate hex fields --------------------------------------------------
  const cryptSeedVal = $id('adv-crypt-seed').value.trim();
  if (cryptSeedVal && !/^[0-9a-fA-F]{32}$/.test(cryptSeedVal)) {
    log('Crypt Seed must be a 32-character (16 bytes) hex string or empty for auto-generation.', 'error');
    return false;
  }

  // Version-3+-only hex fields: only read and validate when relevant.
  let openPsidVal = '';
  let gamePaidVal = '';
  let shelluiPaidVal = '';
  let partialIdpsVal = '';
  let copy_ctr = 0;

  if (isV3Plus) {
    openPsidVal = $id('adv-open-psid').value.trim();
    if (openPsidVal && !/^[0-9a-fA-F]{32}$/.test(openPsidVal)) {
      log('Open PSID must be a 32-character (16 bytes) hex string.', 'error');
      return false;
    }

    gamePaidVal = $id('adv-game-paid').value.trim();
    if (gamePaidVal && !/^[0-9a-fA-F]{16}$/.test(gamePaidVal)) {
      log('Game PAID must be a 16-character (8 bytes) hex string.', 'error');
      return false;
    }

    shelluiPaidVal = $id('adv-shellui-paid').value;

    partialIdpsVal = $id('adv-partial-idps').value.trim();
    if (partialIdpsVal && !/^[0-9a-fA-F]{8}$/.test(partialIdpsVal)) {
      log('Partial IDPS must be an 8-character (4 bytes) hex string.', 'error');
      return false;
    }

    const copyCtrRaw = $id('adv-copy-ctr').value.trim();
    if (copyCtrRaw === '') {
      copy_ctr = 0;
    } else {
      copy_ctr = parseInt(copyCtrRaw, 10);
      if (Number.isNaN(copy_ctr)) {
        log('Copy Counter must be a valid number.', 'error');
        return false;
      }
      if (copy_ctr < 0) {
        log('Copy Counter must be a non-negative number.', 'error');
        return false;
      }
    }
  }

  const accountIdVal = $id('adv-account-id').value.trim();
  if (accountIdVal && !/^[0-9a-fA-F]{16}$/.test(accountIdVal)) {
    log('Account ID must be a 16-character (8 bytes) hex string.', 'error');
    return false;
  }

  // --- Validate numeric fields ----------------------------------------------
  // Version fields are now <select> dropdowns; the selected value is always a
  // valid positive integer populated from the status API.
  const sealed_key_version = parseInt($id('adv-sealed-key-ver').value, 10) || 1;

  // --- Validate num_blocks --------------------------------------------------
  // 0 (or empty) means "read from param.sfo"; the backend enforces the real
  // minimums (>= 96 and >= data size). Any explicit positive integer is passed
  // through as the override value.
  const numBlocksRaw = $id('adv-num-blocks').value.trim();
  let num_blocks;
  if (numBlocksRaw === '' || numBlocksRaw === '0') {
    num_blocks = 0;
  } else {
    num_blocks = parseInt(numBlocksRaw, 10);
    if (Number.isNaN(num_blocks) || !Number.isFinite(num_blocks) || num_blocks < 0) {
      log('Number of Blocks must be a non-negative integer (0 = use param.sfo value).', 'error');
      return false;
    }
  }

  // For sd_key_ver <= 2, omit fields that the backend ignores anyway
  // (info_data is zeroed, no auth code block exists).
  const result = {
    is_encrypted: $id('adv-is-encrypted').checked,
    is_signed: $id('adv-is-signed').checked,
    format: parseInt($id('adv-pfs-format').value, 10),
    basic_block_size: parseInt($id('adv-block-size').value, 10),
    sd_key_ver,
    sealed_key_version,
    crypt_seed: cryptSeedVal,
    account_id: accountIdVal,
    num_blocks,
  };

  if (sd_key_ver > 2) {
    result.open_psid = openPsidVal;
    result.game_paid = gamePaidVal;
    result.shellui_paid = shelluiPaidVal;
    result.partial_idps = partialIdpsVal;
    result.copy_ctr = copy_ctr;
  }

  return result;
}

// ============================================================================
// INPUT VALIDATION
//
// Client-side size checks that run immediately when a file is selected, giving
// instant feedback instead of waiting for the server round-trip.
// ============================================================================

/**
 * Validate the sealed key file size immediately on selection.
 *
 * Rejects anything other than exactly `SEALED_KEY_SIZE` bytes; clears the
 * input and marks the drop zone red on failure.
 */
function validateSealedKey() {
  const input = $id('input-sealedkey');
  const file = input.files[0];
  if (!file) {
    return;
  }
  if (file.size !== SEALED_KEY_SIZE) {
    log('Sealed key file must be exactly ' + SEALED_KEY_SIZE + ' bytes (got ' + file.size + ' bytes).', 'error');
    _markDropInvalid(input);
    input.value = '';
    $id('sealedkey-file-name').textContent = '';
  } else {
    _clearDropInvalid(input);
  }
  updateRunButtonState();
}

/**
 * Validate the save-data / original-save file against the minimum size.
 *
 * Rejects files smaller than `MIN_SAVE_SIZE` bytes; clears the input and marks
 * the drop zone red on failure.
 */
function validateSaveFile() {
  const input = $id('input-save');
  const file = input.files[0];
  if (!file) return;
  if (file.size < MIN_SAVE_SIZE) {
    log('Save data file must be at least ' + MIN_SAVE_SIZE + ' bytes (got ' + file.size + ' bytes).', 'error');
    _markDropInvalid(input);
    input.value = '';
    $id('save-file-name').textContent = '';
  } else {
    _clearDropInvalid(input);
  }
  updateRunButtonState();
}

// ============================================================================
// FILE SELECTION HELPERS
//
// Display the selected filename (with size) and handle drag-and-drop file
// assignment into hidden <input> elements.
// ============================================================================

/**
 * Update the filename label for a file input after selection.
 *
 * Clears any previous invalid indicator on the drop zone so a fresh file
 * selection always starts with a clean visual state.
 *
 * @param {HTMLInputElement} input    - The file input element.
 * @param {string}           nameElId - ID of the label element to update.
 */
function onFileSelect(input, nameElId) {
  _clearDropInvalid(input);

  const el = $id(nameElId);
  if (input.files.length > 0) {
    el.textContent = input.files[0].name + ' (' + formatBytes(input.files[0].size) + ')';
  } else {
    el.textContent = '';
  }
}

/**
 * Format a byte count as a human-readable string (e.g. "3.1 MB").
 *
 * Uses base-1024 (binary) units. The index is clamped to the last entry so
 * astronomically large values don't overrun the array.
 *
 * @param {number} bytes - Byte count.
 * @returns {string} Formatted string with unit suffix.
 */
function formatBytes(bytes) {
  if (bytes === 0) {
    return '0 B';
  }
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB', 'ZB', 'YB'];
  let i = Math.floor(Math.log(bytes) / Math.log(k));
  if (i >= sizes.length) {
    i = sizes.length - 1;
  }
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

// --- Drag-and-drop highlighting & file assignment ---------------------------
// When files are dragged onto a `.file-drop` element we transfer them into the
// hidden <input> so the rest of the form logic (name labels, validation, run-
// button state) works transparently.
//
// During dragover we also preview whether the first file would be accepted by
// checking its size against the sealed-key and save-file rules; the drop zone
// turns red while the pointer is over it so the user gets feedback before
// dropping.
document.querySelectorAll('.file-drop').forEach(drop => {
  drop.addEventListener('dragover', e => {
    if (drop.classList.contains('disabled')) return;

    // Preview whether the dragged file would pass validation.
    if (e.dataTransfer.items && e.dataTransfer.items.length) {
      const item = e.dataTransfer.items[0];
      if (item.kind === 'file') {
        const file = item.getAsFile();
        if (file) {
          const input = drop.querySelector('input[type="file"]');
          let invalidDrag = false;
          if (input) {
            if (input.id === 'input-save' && file.size < MIN_SAVE_SIZE) {
              invalidDrag = true;
            } else if (input.id === 'input-sealedkey' && file.size !== SEALED_KEY_SIZE) {
              invalidDrag = true;
            }
          }
          drop.classList.toggle('drag-invalid', invalidDrag);
        }
      }
    }

    e.preventDefault();
    drop.classList.add('drag-over');
  });

  drop.addEventListener('dragleave', () => {
    drop.classList.remove('drag-over');
    drop.classList.remove('drag-invalid');
  });

  drop.addEventListener('drop', e => {
    if (drop.classList.contains('disabled')) return;
    e.preventDefault();
    drop.classList.remove('drag-over', 'drag-invalid');

    // Copy dropped files into the associated <input> via a DataTransfer object
    // (directly assigning `input.files` is not spec-safe in all browsers) and
    // fire the change event so existing listeners run.
    const input = drop.querySelector('input[type="file"]');
    if (input && e.dataTransfer.files && e.dataTransfer.files.length) {
      const dt = new DataTransfer();
      for (const file of e.dataTransfer.files) {
        dt.items.add(file);
      }
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    }
  });
});

// ============================================================================
// LOGGING (mode-specific)
//
// Timestamped, colour-coded log messages appended to the mode's log panel.
// Supports both single-message (`log`) and batch (`appendLogs`) entry points.
// ============================================================================

/**
 * Cached log-panel elements keyed by mode.
 * @type {Object.<string, HTMLElement>}
 */
const _cachedLogPanels = {};

/**
 * Retrieve (and cache) the log panel element for a given mode.
 *
 * @param {string} [mode] - Mode to look up.
 * @returns {HTMLElement}
 */
function getLogPanel(mode) {
  mode = normMode(mode);
  let panel = _cachedLogPanels[mode];
  if (!panel) {
    panel = $id('log-panel-' + mode);
    _cachedLogPanels[mode] = panel;
  }
  return panel;
}

/**
 * Clear the log panel for a given mode, restoring the idle placeholder.
 * @param {string} [mode]
 */
function clearLog(mode) {
  mode = normMode(mode);
  const panel = getLogPanel(mode);
  panel.textContent = 'Waiting for action...';
  logState[mode] = false;
}

/**
 * Tracks whether the placeholder text has been cleared for each mode.
 * @type {Object.<string, boolean>}
 */
let logState = { decrypt: false, encrypt: false };

/**
 * Append multiple log entries in a single DOM operation.
 *
 * Uses a DocumentFragment to batch insertions so the browser only performs one
 * layout / paint pass, reducing thrashing when the backend returns a large
 * burst of messages.
 *
 * @param {Array.<{message: string, level: string}>} entries - Log entries.
 * @param {string} [mode] - Target mode.
 */
function appendLogs(entries, mode) {
  mode = normMode(mode);
  const panel = getLogPanel(mode);
  const frag = document.createDocumentFragment();

  for (const entry of entries) {
    const span = document.createElement('span');
    span.className = 'log-' + (entry.level || 'info');
    span.textContent = `[${new Date().toLocaleTimeString()}] ${entry.message}\n`;
    frag.appendChild(span);
  }

  panel.appendChild(frag);
  panel.scrollTop = panel.scrollHeight;
}

/**
 * Append a single timestamped log message to the current mode's panel.
 *
 * On the first call per mode the idle placeholder text is cleared.
 *
 * @param {string} msg            - Message text.
 * @param {string} [level='info'] - Severity class (info / warning / error / success).
 * @param {string} [mode]         - Target mode (defaults to current).
 */
function log(msg, level = 'info', mode) {
  mode = normMode(mode);
  const panel = getLogPanel(mode);
  if (!logState[mode]) {
    panel.textContent = '';
    logState[mode] = true;
  }
  const span = document.createElement('span');
  span.className = 'log-' + level;
  const ts = new Date().toLocaleTimeString();
  span.textContent = '[' + ts + '] ' + msg + '\n';
  panel.appendChild(span);
  panel.scrollTop = panel.scrollHeight;
}

// ============================================================================
// STATUS HELPERS (mode-specific)
//
// Badge, text, progress bar, and result-area accessors with per-element
// caching for polling hot-paths.
// ============================================================================

/** @type {Object.<string, HTMLElement>} */
const _cachedStatusBadges = {};
/** @type {Object.<string, HTMLElement>} */
const _cachedStatusTexts = {};

/**
 * Retrieve (and cache) the status badge element for a given mode.
 * @param {string} [mode]
 * @returns {HTMLElement}
 */
function getStatusBadge(mode) {
  mode = normMode(mode);
  let el = _cachedStatusBadges[mode];
  if (!el) {
    el = $id('status-badge-' + mode);
    _cachedStatusBadges[mode] = el;
  }
  return el;
}

/**
 * Retrieve (and cache) the status text element for a given mode.
 * @param {string} [mode]
 * @returns {HTMLElement}
 */
function getStatusText(mode) {
  mode = normMode(mode);
  let el = _cachedStatusTexts[mode];
  if (!el) {
    el = $id('status-text-' + mode);
    _cachedStatusTexts[mode] = el;
  }
  return el;
}

/**
 * Update the status badge class and text for a given mode.
 *
 * @param {string} state  - CSS class name (idle / running / success / error).
 * @param {string} text   - Human-readable status label.
 * @param {string} [mode]
 */
function setStatus(state, text, mode) {
  mode = normMode(mode);
  const badge = getStatusBadge(mode);
  badge.className = 'status-badge ' + state;
  getStatusText(mode).textContent = text;
}

/**
 * Show the progress bar.
 *
 * @param {boolean} indeterminate - If true, use the shimmer animation
 *   instead of a determinate width.
 */
function showProgress(indeterminate) {
  const container = els.progressContainer;
  const bar = els.progressBar;
  container.classList.add('active');
  if (indeterminate) {
    bar.style.width = '0%';
    bar.classList.add('indeterminate');
  } else {
    bar.classList.remove('indeterminate');
  }
}

/**
 * Set the progress bar to a determinate percentage.
 *
 * Removes the indeterminate shimmer if it was active and clamps the value to
 * [0, 100].
 *
 * @param {number} pct - Percentage (0-100).
 */
function setProgress(pct) {
  const bar = els.progressBar;
  bar.classList.remove('indeterminate');
  bar.style.width = Math.min(100, Math.max(0, pct)) + '%';
}

/**
 * Hide the progress bar and reset it to 0%.
 */
function hideProgress() {
  const container = els.progressContainer;
  const bar = els.progressBar;
  container.classList.remove('active');
  bar.classList.remove('indeterminate');
  bar.style.width = '0%';
}

/** @type {Object.<string, HTMLElement>} */
const _cachedResultAreas = {};

/**
 * Retrieve (and cache) the result-area container for a given mode.
 * @param {string} [mode]
 * @returns {HTMLElement}
 */
function getResultArea(mode) {
  mode = normMode(mode);
  let el = _cachedResultAreas[mode];
  if (!el) {
    el = $id('result-area-' + mode);
    _cachedResultAreas[mode] = el;
  }
  return el;
}

/** @type {Object.<string, HTMLElement>} */
const _cachedResultContent = {};

/**
 * Retrieve (and cache) the result-content container for a given mode.
 * @param {string} [mode]
 * @returns {HTMLElement}
 */
function getResultContent(mode) {
  mode = normMode(mode);
  let el = _cachedResultContent[mode];
  if (!el) {
    el = $id('result-content-' + mode);
    _cachedResultContent[mode] = el;
  }
  return el;
}

// ============================================================================
// FORM RESET
//
// Aborts in-flight requests, clears inputs and UI state, and re-enables
// interactions. Operates on the current mode only so the other mode's results
// are preserved.
// ============================================================================

/**
 * Reset the form for the current mode.
 *
 * Aborts any in-flight fetch/poll, clears file inputs and their labels, resets
 * mode-specific fields (PSID for decrypt, modified files and advanced panel
 * for encrypt), hides result and game-info panels, restores status to idle,
 * and re-enables all inputs.
 */
function resetForm(suppressLog = false) {
  const m = currentMode;
  const s = S(m);

  // Abort any in-flight requests for this mode only.
  if (s.abortCtrl) {
    s.abortCtrl.abort(); s.abortCtrl = null;
  }
  if (s.pollTimer) {
    clearTimeout(s.pollTimer); s.pollTimer = null;
  }

  // Clear shared file inputs.
  $id('input-sealedkey').value = '';
  $id('input-save').value = '';
  $id('sealedkey-file-name').textContent = '';
  $id('save-file-name').textContent = '';
  document.querySelectorAll('.file-drop').forEach(d => {
    d.classList.remove('invalid', 'disabled');
  });

  // Mode-specific fields.
  if (m === 'decrypt') {
    $id('input-psid').value = '';
  } else {
    $id('input-save-zip').value = '';
    $id('save-zip-file-name').textContent = '';
    clearAdvancedFields();
    if (advancedOpen) {
      toggleAdvanced();
    }
  }

  // Reset this mode's result, status, log, and state.
  getResultArea(m).classList.remove('visible');
  if (m === 'decrypt') {
    $id('card-info-decrypt').classList.remove('visible');
    setGameIcon(null);
    const titleEl = $id('game-title-decrypt');
    titleEl.textContent = '-';
    titleEl.title = '';
    $id('title-id-decrypt').textContent = '-';
    $id('account-id-decrypt').textContent = '-';
  }
  setStatus('idle', 'Idle', m);
  clearLog(m);
  if (!suppressLog) {
    log('Form reset.', 'info', m);
  }

  s.jobId = null;
  s.resultBlob = null;
  s.downloadUrl = null;
  s.pollFailures = 0;
  s.account_id = null;
  s.title_id = null;
  s.game_title = null;

  hideProgress();

  // Re-enable inputs in case they were disabled by an in-progress job.
  setFileInputsDisabled(false);
  updateRunButtonState();
}

// ============================================================================
// RUN ACTION (submit to Drogon backend)
//
// Validates inputs, builds a FormData payload, submits to the appropriate
// endpoint, and starts polling for results.
// ============================================================================

/**
 * Hide any previous result content and clear per-mode result state.
 *
 * Used at the start of `runAction` and during reset to ensure old results
 * don't linger when a new job begins or a request fails.
 *
 * @param {string} [mode] - Mode to clear (defaults to current).
 */
function clearResultState(mode) {
  mode = normMode(mode);
  const s = S(mode);
  getResultArea(mode).classList.remove('visible');
  if (mode === 'decrypt') {
    els.infoCardDecrypt.classList.remove('visible');
    setGameIcon(null);
    els.gameTitleDecrypt.textContent = '-';
    els.gameTitleDecrypt.title = '';
    els.titleIdDecrypt.textContent = '-';
    els.accountIdDecrypt.textContent = '-';
  }
  s.resultBlob = null;
  s.downloadUrl = null;
  s.pollFailures = 0;
  s.account_id = null;
  s.title_id = null;
  s.game_title = null;
}

/**
 * Submit a decrypt or encrypt job to the Drogon backend.
 *
 * Workflow:
 *   1. Validate all required inputs (sealed key size, save file size, PSID hex
 *      format in decrypt mode, modified files in encrypt mode).
 *   2. Verify the API key via `ensureAuth()`.
 *   3. Build a multipart FormData payload with the files and any advanced
 *      parameter overrides.
 *   4. POST to `/api/decrypt` or `/api/encrypt`.
 *   5. If the server returns a `job_id`, start recursive polling via
 *      `startPolling`. If the response contains an immediate `status:
 *      "complete"`, call `onJobComplete` directly.
 *
 * Errors at any stage are caught, logged, and reflected in the status badge.
 * The abort controller is shared with the polling loop so a reset or mode
 * switch cancels everything cleanly.
 *
 * @returns {Promise<void>}
 */
async function runAction() {
  const runMode = currentMode;
  const s = S(runMode);

  // Clear leftover results / state.
  clearResultState(runMode);
  setStatus('idle', 'Idle', runMode);
  hideProgress();

  // --- Input validation -----------------------------------------------------
  if (runMode === 'decrypt') {
    const sealedKeyFile = $id('input-sealedkey').files[0];
    const saveFile = $id('input-save').files[0];

    if (!sealedKeyFile) {
      log('Please select a sealed key file.', 'error', runMode);
      return;
    }
    if (sealedKeyFile.size !== SEALED_KEY_SIZE) {
      log('Sealed key file must be exactly ' + SEALED_KEY_SIZE + ' bytes (got ' + sealedKeyFile.size + ' bytes).', 'error', runMode);
      return;
    }

    if (!saveFile) {
      log('Please select a save data file.', 'error', runMode);
      return;
    }
    if (saveFile.size < MIN_SAVE_SIZE) {
      log('Save file is too small; it must be at least ' + MIN_SAVE_SIZE + ' bytes (got ' + saveFile.size + ' bytes).', 'error', runMode);
      return;
    }

    // PSID hex validation (decrypt only).
    const psidField = $id('input-psid');
    const psid = psidField.value.trim();
    if (psid) {
      if (!/^[0-9a-fA-F]{32}$/.test(psid)) {
        _markTextInvalid(psidField);
        log('Open PSID must be a 32-character (16 bytes) hex string.', 'error', runMode);
        return;
      } else {
        _clearTextInvalid(psidField);
      }
    }
  } else {
    // Encrypt mode: require save ZIP.
    const saveZipFile = $id('input-save-zip').files[0];
    if (!saveZipFile) {
      log('Please select a save files ZIP archive.', 'error', runMode);
      return;
    }
  }

  // --- Max upload size check ------------------------------------------------
  // Compare the total payload size against the server's advertised limit
  // (fetched from /api/status). This catches oversized uploads before wasting
  // bandwidth and avoids the opaque "Failed to fetch" error that browsers
  // report when the server (or a reverse proxy) resets the connection mid-
  // upload.
  if (serverMaxUploadBytes > 0) {
    let totalBytes = 0;
    if (runMode === 'decrypt') {
      const sk = $id('input-sealedkey').files[0];
      const sf = $id('input-save').files[0];
      if (sk) {
        totalBytes += sk.size;
      }
      if (sf) {
        totalBytes += sf.size;
      }
    } else {
      const sz = $id('input-save-zip').files[0];
      if (sz) {
        totalBytes += sz.size;
      }
    }
    if (totalBytes > serverMaxUploadBytes) {
      const limitMb = (serverMaxUploadBytes / (1024 * 1024)).toFixed(0);
      const fileMb  = (totalBytes / (1024 * 1024)).toFixed(1);
      log('Selected files total ' + fileMb + ' MB which exceeds the server\'s ' + limitMb + ' MB upload limit. Ask the server operator to increase --max_upload_mb.', 'error', runMode);
      return;
    }
  }

  // --- Authentication -------------------------------------------------------
  try {
    await ensureAuth();
  } catch (err) {
    log('Authentication failed: ' + err.message, 'error', runMode);
    return;
  }

  // --- Build form data ------------------------------------------------------
  const formData = new FormData();
  formData.append('mode', currentMode);

  if (runMode === 'decrypt') {
    formData.append('sealed_key', $id('input-sealedkey').files[0]);
    formData.append('save_file', $id('input-save').files[0]);
    const psid = $id('input-psid').value.trim();
    if (psid) {
      formData.append('open_psid', psid);
    }
  } else {
    // Encrypt mode: send the save ZIP and params.
    formData.append('save_file', $id('input-save-zip').files[0]);

    // Collect and validate advanced parameters.
    const params = getAdvancedOverrides();
    if (params === false) {
      return; // Validation error already logged.
    }
    formData.append('params', JSON.stringify(params));
  }

  // --- UI updates -----------------------------------------------------------
  setStatus('running', runMode === 'decrypt' ? 'Decrypting...' : 'Encrypting...', runMode);
  showProgress(true);
  setRunDisabled(true);
  setFileInputsDisabled(true);

  // Abort any previous in-flight operation before starting a new one.
  if (s.abortCtrl) {
    s.abortCtrl.abort();
  }
  s.abortCtrl = new AbortController();

  log('Uploading files...', 'info', runMode);

  // --- Submit ---------------------------------------------------------------
  try {
    const resp = await fetchWithAuth(API_BASE + '/' + runMode, {
      method: 'POST',
      body: formData,
      signal: s.abortCtrl.signal,
    });

    if (!resp.ok) {
      if (resp.status === 503) {
        throw new Error('Server is busy processing other jobs. Please try again in a moment.');
      }
      const errBody = await resp.text();
      throw new Error('Server returned ' + resp.status + ': ' + errBody);
    }

    const data = await resp.json();

    if (data.error) {
      throw new Error(data.error);
    }

    // The server either returns a job_id for async polling or an immediate
    // "complete" status for small saves.
    if (data.job_id) {
      s.jobId = data.job_id;
      log('Job submitted: ' + data.job_id, 'info', runMode);
      startPolling(data.job_id, runMode);
    } else if (data.status === 'complete') {
      onJobComplete(data, runMode);
    }

  } catch (err) {
    // Job is no longer in-flight regardless of the failure mode
    s.jobId = null;

    if (err instanceof AuthError) {
      // Redirect already initiated in fetchWithAuth; nothing more to do.
      return;
    }

    if (err.name === 'AbortError') {
      log('Operation cancelled.', 'warning', runMode);
      setStatus('idle', 'Cancelled', runMode);
    } else if (err instanceof TypeError && /fetch/i.test(err.message)) {
      // "TypeError: Failed to fetch" means the connection was reset or refused
      // before a response arrived. For uploads this usually indicates a
      // body-size limit enforced by a reverse proxy (e.g.
      // nginx client_max_body_size) or Docker/container resource constraints
      // (OOM-kill). Surface actionable guidance.
      log('Error: Upload failed (network error). This is often caused by: '
        + '(1) a reverse proxy limiting request body size (e.g. nginx client_max_body_size), '
        + '(2) the Docker container running out of memory, or '
        + '(3) a CDN upload cap (e.g. Cloudflare\'s 100 MB limit on free plans). '
        + 'Check proxy, CDN, and container logs for details.', 'error', runMode);
      setStatus('error', 'Failed', runMode);
    } else {
      log('Error: ' + err.message, 'error', runMode);
      setStatus('error', 'Failed', runMode);
    }
    hideProgress();
    setRunDisabled(false);
    setFileInputsDisabled(false);
  }
}

// ============================================================================
// POLLING
//
// Recursive-timeout loop that checks `/api/job/<id>` until the job completes,
// errors out, or the failure counter is exhausted.
// ============================================================================

/**
 * Begin polling for job status.
 *
 * Uses a recursive `setTimeout` pattern (not `setInterval`) so each poll waits
 * for the previous response before scheduling the next one, preventing request
 * pile-up on slow connections. The timer handle is stored in `modeState` so
 * `resetForm` can cancel it.
 *
 * @param {string} jobId - Server-assigned job identifier.
 * @param {string} mode  - Mode that submitted the job.
 */
function startPolling(jobId, mode) {
  const s = S(mode);

  // Guard: if the stored jobId doesn't match, bail out.
  if (s.jobId !== jobId) {
    return;
  }

  if (s.pollTimer) {
    clearTimeout(s.pollTimer);
    s.pollTimer = null;
  }
  s.pollFailures = 0;

  /**
   * Execute a single polling iteration.
   *
   * Fetches the status endpoint, appends any new log messages, updates the
   * progress bar, and either schedules the next poll, calls `onJobComplete`,
   * or gives up after too many failures.
   *
   * @returns {Promise<void>}
   */
  async function doPoll() {
    // Double-check the jobId - clearing the timer alone doesn't prevent an
    // already-fired timeout handler from executing.
    if (s.jobId !== jobId) {
      return;
    }

    try {
      const resp = await fetchWithAuth(API_BASE + '/job/' + jobId, {
        signal: s.abortCtrl ? s.abortCtrl.signal : undefined,
      });
      if (!resp.ok) throw new Error('Status check failed');

      let data;
      try {
        data = await resp.json();
      } catch (jsonErr) {
        throw new Error('Malformed JSON in status response');
      }

      if (!data || typeof data.status !== 'string') {
        throw new Error('Malformed status response');
      }

      // Reset failure counter on success.
      s.pollFailures = 0;

      // Batch-append new log messages to minimise DOM thrashing.
      if (data.logs && data.logs.length) {
        appendLogs(data.logs, mode);
      }

      // Update determinate progress if the server provides a percentage.
      if (typeof data.progress === 'number') {
        setProgress(data.progress);
      }

      // --- Terminal states --------------------------------------------------
      if (data.status === 'complete') {
        s.pollTimer = null;
        data._jobId = jobId;
        onJobComplete(data, mode);
        return;
      } else if (data.status === 'error') {
        s.pollTimer = null;
        // Clear jobId since the job has terminally failed
        s.jobId = null;
        log('Job failed: ' + (data.error || 'Unknown error'), 'error', mode);
        setStatus('error', 'Failed', mode);
        hideProgress();
        setRunDisabled(false);
        setFileInputsDisabled(false);
        return;
      }

      // --- Schedule next iteration ------------------------------------------
      s.pollTimer = setTimeout(doPoll, POLL_INTERVAL);
    } catch (err) {
      if (err instanceof AuthError) {
        // Authentication failed while polling; redirect already in progress
        // and abort further retries.
        return;
      }

      if (err.name === 'AbortError') {
        // Caller has aborted - restore the UI so the form is never left locked
        // even if the abort comes from an unexpected path.
        s.pollTimer = null;
        s.jobId = null;
        setRunDisabled(false);
        setFileInputsDisabled(false);
        return;
      }
      s.pollFailures++;
      if (s.pollFailures >= MAX_POLL_FAILURES) {
        s.pollTimer = null;
        log('Lost connection to server after ' + MAX_POLL_FAILURES + ' retries.', 'error', mode);
        setStatus('error', 'Connection Lost', mode);
        hideProgress();
        setRunDisabled(false);
        setFileInputsDisabled(false);
      } else {
        log('Polling error (retry ' + s.pollFailures + '/' + MAX_POLL_FAILURES + '): ' + err.message, 'warning', mode);
        s.pollTimer = setTimeout(doPoll, POLL_INTERVAL);
      }
    }
  }

  // Kick off the first poll immediately.
  doPoll();
}

// ============================================================================
// JOB COMPLETE HANDLER
//
// Called when a job reaches the "complete" status. Populates game metadata,
// fetches the icon, builds a per-file download list, and reveals the result
// panel.
// ============================================================================

/**
 * Process a completed job response.
 *
 * For decrypt jobs:
 *   - Populates the Game Info panel (title, title ID, account ID).
 *   - Fetches the game icon (`sce_sys/icon0.png`) via the download-file
 *     endpoint and displays it using `setGameIcon`.
 *   - Builds a clickable file list with per-file download links.
 *
 * For encrypt jobs:
 *   - Displays a simple "ready for download" message.
 *
 * Both modes store the download URL and reveal the result panel.
 *
 * @param {Object} data - Job completion response from the server.
 * @param {string} [mode] - Mode that submitted the job.
 * @returns {Promise<void>}
 */
async function onJobComplete(data, mode) {
  const completedMode = normMode(mode);
  const s = S(completedMode);

  // A completed job is no longer considered "in flight"
  s.jobId = null;

  setProgress(100);
  setStatus('success', 'Complete', completedMode);
  log('Operation completed successfully!', 'success', completedMode);
  setRunDisabled(false);
  setFileInputsDisabled(false);

  const resultArea = getResultArea(completedMode);
  const resultContent = getResultContent(completedMode);
  resultContent.textContent = '';

  // Store the download URL for the bulk download button.
  s.downloadUrl = data.download_url || null;

  // --- Decrypt-specific: game info & icon -----------------------------------
  if (completedMode === 'decrypt') {
    // Store metadata for fallback download filenames.
    s.account_id = data.account_id || null;
    s.title_id = data.title_id || null;
    s.game_title = data.game_title || null;

    // Populate the info panel.
    const infoCard = els.infoCardDecrypt;
    const fullTitle = data.game_title || 'Unknown';
    els.gameTitleDecrypt.textContent = fullTitle;
    els.gameTitleDecrypt.title = fullTitle;
    els.titleIdDecrypt.textContent = data.title_id || 'Unknown';
    els.accountIdDecrypt.textContent = data.account_id || 'Unknown';

    // Attempt to fetch the game icon from the output files.
    let iconFile = null;
    if (data.files && data.files.length) {
      iconFile = data.files.find(f => f.name.toLowerCase() === 'sce_sys/icon0.png');
    }
    if (iconFile) {
      // Fetch image with the API key header. Only update the icon if the user
      // hasn't switched modes while the request was in flight.
      const s2 = S('decrypt');
      fetchWithAuth(API_BASE + '/download-file/' + data._jobId + '?file=' + encodeURIComponent(iconFile.name), {
        signal: s2.abortCtrl ? s2.abortCtrl.signal : undefined,
      })
        .then(r => r.blob())
        .then(blob => {
          if (completedMode === currentMode && currentMode === 'decrypt') {
            setGameIcon(blob);
          }
        })
        .catch(err => {
          if (err.name !== 'AbortError' && completedMode === currentMode && currentMode === 'decrypt') {
            setGameIcon(null);
          }
        });
    } else {
      if (completedMode === currentMode && currentMode === 'decrypt') {
        setGameIcon(null);
      }
    }

    infoCard.classList.add('visible');
  }

  // --- File list ------------------------------------------------------------
  if (completedMode === 'decrypt' && data.files && data.files.length) {
    // Build a per-file download list. Anchor tags can't carry the custom API
    // key header, so each link triggers `downloadFileWithAuth` via JS.
    const ul = document.createElement('ul');
    ul.className = 'file-list';
    data.files.forEach(f => {
      const li = document.createElement('li');
      const a = document.createElement('a');
      a.href = '#';
      a.textContent = f.name;
      a.title = f.name;
      a.addEventListener('click', e => {
        e.preventDefault();
        downloadFileWithAuth(data._jobId, f.name, completedMode);
      });
      li.appendChild(document.createTextNode('\u{1F4C4} '));
      li.appendChild(a);
      const span = document.createElement('span');
      span.className = 'file-size';
      span.textContent = formatBytes(f.size);
      li.appendChild(span);
      ul.appendChild(li);
    });
    resultContent.appendChild(ul);
  } else if (s.downloadUrl) {
    const p = document.createElement('p');
    p.style.color = 'var(--text)';
    p.style.fontSize = '0.9rem';
    p.textContent = completedMode === 'decrypt' ? 'Decrypted save data ready for download.' : 'Encrypted save file ready for download.';
    resultContent.appendChild(p);
  }

  resultArea.classList.add('visible');
  setTimeout(() => hideProgress(), 800);
}

// ============================================================================
// DOWNLOAD RESULT
//
// Fetches the bulk result archive when the user clicks the Download button,
// using the stored download URL or constructing one from the job ID.
// ============================================================================

/**
 * Download the result archive for the current mode.
 *
 * Constructs a fallback filename from the stored game metadata (account ID,
 * title ID, game title) so users get a descriptive name even if the server's
 * Content-Disposition header is missing.
 *
 * @returns {Promise<void>}
 */
async function downloadResult() {
  const m = currentMode;
  const s = S(m);
  const dlUrl = s.downloadUrl || (s.jobId ? API_BASE + '/download/' + s.jobId : null);
  if (!dlUrl) {
    log('No result to download.', 'warning', m);
    return;
  }

  const btn = $id('btn-download-' + m);
  btn.disabled = true;

  try {
    log('Downloading result...', 'info', m);

    // Build a descriptive fallback filename from job metadata.
    let fallbackName = m === 'decrypt' ? 'decrypted_save.zip' : 'encrypted_save.zip';
    if (m === 'decrypt') {
      const parts = [];
      if (s.account_id) {
        parts.push(s.account_id);
      }
      if (s.title_id) {
        parts.push(s.title_id);
      }
      if (s.game_title) {
        parts.push(s.game_title.replace(/\s+/g, '_'));
      }
      if (parts.length) {
        fallbackName = parts.join('_') + '.zip';
      }
    }

    await downloadUrlWithAuth(dlUrl, fallbackName);
  } catch (err) {
    log('Error: ' + err.message, 'error', m);
  } finally {
    btn.disabled = false;
  }
}

// ============================================================================
// TOOLTIP
//
// Positions the shared #tooltip div above the hovered .info-tip icon, clamped
// to the viewport so it never causes horizontal scroll.
// ============================================================================

(function initTooltips() {
  const tip = document.getElementById('tooltip');
  if (!tip) {
    return;
  }

  const GAP = 8; // px between icon and tooltip bottom edge
  const MARGIN = 32; // Min distance from viewport edges

  document.addEventListener('mouseover', (e) => {
    const target = e.target.closest('.info-tip');
    if (!target) {
      return;
    }

    const text = target.dataset.tip;
    if (!text) {
      return;
    }

    tip.textContent = text;
    tip.classList.add('visible');

    // Position after paint so getBoundingClientRect reflects actual size.
    requestAnimationFrame(() => {
      const icon = target.getBoundingClientRect();
      const tw = tip.offsetWidth;
      const th = tip.offsetHeight;
      const vw = window.innerWidth;

      // Centre horizontally over the icon, then clamp to viewport.
      let left = icon.left + icon.width / 2 - tw / 2;
      left = Math.max(MARGIN, Math.min(left, vw - tw - MARGIN));

      // Prefer above; fall back to below if not enough room.
      let top = icon.top - th - GAP;
      if (top < MARGIN) {
        top = icon.bottom + GAP;
      }

      tip.style.left = left + 'px';
      tip.style.top = top + 'px';
    });
  });

  document.addEventListener('mouseout', (e) => {
    if (!e.target.closest('.info-tip')) {
      return;
    }
    tip.classList.remove('visible');
  });
}());
