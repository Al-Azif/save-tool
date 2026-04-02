/* File:            auth.js
 * Summary:         Client-side logic for the auth.html API key authentication
                    page.
 * Description:     On load, attempts a silent GET /api/auth using any key
 *                  already in sessionStorage (shared with app.js and status.js
 *                  via KEY_STORAGE_KEY). If the server returns 200 the key is
 *                  valid (or auth is disabled) and the user is forwarded to /.
 *                  If 401, the form card is shown for a fresh key. On form
 *                  submission the key is sent to /api/auth: 200 stores and
 *                  redirects, 401 shows "Invalid API key.", other statuses
 *                  show the HTTP code, network errors show the caught message.
 * Responsibilities:
 *   - Validate stored API key silently on page load.
 *   - Show authentication form when no valid key exists.
 *   - Store valid key in sessionStorage and redirect to /.
 *   - Display inline error messages for failed auth attempts.
 * Notes:           Vanilla ES2020 JavaScript, no build step required. Loaded
 *                  with "defer" from auth.html so the DOM exists when this
 *                  runs.
 */

'use strict';

// ============================================================================
// Constants
// ============================================================================

/** sessionStorage key shared with `app.js`. */
const KEY_STORAGE_KEY = 'ps4-status-api-key';

/** Endpoint used exclusively for API key validation. */
const AUTH_URL = '/api/auth';

/** Path to redirect to after successful authentication. */
const REDIRECT_TARGET = '/';

// ============================================================================
// Helpers
// ============================================================================

/**
 * Shorthand for "document.getElementById".
 * @param {string} id
 * @returns {HTMLElement|null}
 */
function $id(id) {
  return document.getElementById(id);
}

/**
 * Show the auth form card and hide the initialising skeleton.
 */
function showForm() {
  clearError();

  $id('auth-checking').style.display = 'none';
  $id('auth-card').style.display = '';
  $id('auth-key').focus();
}

/**
 * Display an inline error message below the key input.
 * @param {string} msg
 */
function showError(msg) {
  const el = $id('auth-error');
  el.textContent = msg;
  el.style.display = '';
  $id('key-group').classList.add('invalid');
}

/**
 * Clear any inline error and invalid styling.
 */
function clearError() {
  const el = $id('auth-error');
  el.textContent = '';
  el.style.display = 'none';
  $id('key-group').classList.remove('invalid');
}

/**
 * Attempt GET `/api/auth` using the given key.
 *
 * @param {string} key - API key value (may be empty when auth is disabled).
 * @returns {Promise<Response>} The fetch response.
 */
async function callAuth(key) {
  const headers = key ? { 'X-Api-Key': key } : {};
  return fetch(AUTH_URL, { method: 'GET', headers });
}

// ============================================================================
// Silent startup check
// ============================================================================

/**
 * Test the currently stored key (if any) silently on page load.
 *
 * A 200 response means either the stored key is valid or the server has auth
 * disabled; in both cases forward immediately to the main tool. A 401 (or any
 * non-200) response means we need to show the form.
 */
async function silentCheck() {
  const storedKey = sessionStorage.getItem(KEY_STORAGE_KEY) || '';
  try {
    const resp = await callAuth(storedKey);
    if (resp.ok) {
      // Auth passed (or auth is disabled). Keep the stored key and redirect.
      window.location.replace(REDIRECT_TARGET);
      return;
    }
  } catch (_) {
    // Network error - fall through and show the form so the user can retry.
  }
  showForm();
}

// ============================================================================
// Form submission
// ============================================================================

/**
 * Handle the "Continue" button click.
 *
 * Reads the key from the input, calls `/api/auth`, and either redirects or
 * surfaces an error.
 */
async function handleSubmit() {
  clearError();

  const key = $id('auth-key').value.trim();
  const btn = $id('auth-submit');
  btn.disabled = true;
  btn.textContent = 'Checking\u2026';

  try {
    const resp = await callAuth(key);

    if (resp.ok) {
      sessionStorage.setItem(KEY_STORAGE_KEY, key);
      window.location.replace(REDIRECT_TARGET);
      return;
    }

    if (resp.status === 401) {
      showError('Invalid API key. Please check the value and try again.');
    } else {
      showError('Unexpected server response (HTTP\u00a0' + resp.status + ').');
    }
  } catch (err) {
    showError('Network error: ' + err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Continue \u2192';
  }
}

// ============================================================================
// Bootstrap
// ============================================================================

silentCheck();

$id('auth-submit').addEventListener('click', handleSubmit);

// Allow Enter key in the input field to submit.
$id('auth-key').addEventListener('keydown', e => {
  if (e.key === 'Enter') {
    handleSubmit();
  }
});

// Clear the error state as soon as the user starts editing the key.
$id('auth-key').addEventListener('input', clearError);
