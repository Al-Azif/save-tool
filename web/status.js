/* File:            status.js
 * Summary:         Client-side logic for the status.html server statistics
 *                  page.
 * Description:     Fetches GET /api/status once on page load then re-polls
 *                  every 5 seconds, rendering the returned fields into the
 *                  stat-grid tiles. The /api/status endpoint is public and
 *                  does not require an API key.
 * Responsibilities:
 *   - Fetch and display server statistics on page load.
 *   - Re-poll /api/status every 5 seconds automatically.
 *   - Render returned JSON fields into live-updating grid tiles.
 * Notes:           Vanilla ES2020 JavaScript, no build step or bundler
 *                  required. Loaded with "defer" in status.html so the DOM is
 *                  guaranteed to exist.
 */

'use strict';

// ============================================================================
// Constants
// ============================================================================

/** @type {number} Milliseconds between automatic status refreshes. */
const POLL_INTERVAL = 5000;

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
 * Convert a raw seconds count into a human-readable string "Xd Xh Xm Xs".
 * Leading zero-value components are omitted; only the seconds component is
 * always present.
 *
 * @param {number} totalSeconds
 * @returns {string}
 */
function formatUptime(totalSeconds) {
  const d = Math.floor(totalSeconds / 86400);
  const h = Math.floor((totalSeconds % 86400) / 3600);
  const m = Math.floor((totalSeconds % 3600) / 60);
  const s = totalSeconds % 60;

  const parts = [];
  if (d > 0) {
    parts.push(d + 'd');
  }
  if (h > 0) {
    parts.push(h + 'h');
  }
  if (m > 0) {
    parts.push(m + 'm');
  }
  parts.push(s + 's');

  return parts.join(' ');
}

/**
 * Set the text content of an element by ID, replacing any skeleton loader.
 *
 * @param {string}           id   - Target element ID.
 * @param {string|number}    text - Value to display.
 */
function setVal(id, text) {
  const el = $id(id);
  if (el) {
    el.textContent = text;
  }
}

// ============================================================================
// Fetch and render
// ============================================================================

/**
 * Fetch `/api/status`, parse the JSON response, and update every stat tile. On
 * success the refresh indicator turns green; on failure it turns red and an
 * inline error message is shown.
 *
 * @returns {Promise<void>}
 */
async function fetchStatus() {
  const dot = $id('refresh-dot');
  const label = $id('refresh-label');
  const errEl = $id('error-msg');

  try {
    const resp = await fetch('/api/status');

    if (!resp.ok) {
      throw new Error('HTTP ' + resp.status);
    }

    const d = await resp.json();

    // Runtime
    const uptime = parseInt(d.uptime_seconds ?? 0, 10);
    const running = parseInt(d.running_jobs ?? 0, 10);
    const available = parseInt(d.available_jobs ?? 0, 10);
    const total = parseInt(d.total_jobs ?? 0, 10);
    const maxJobs = running + available;

    setVal('val-uptime', formatUptime(uptime));
    setVal('val-threads', d.threads ?? '-');
    setVal('val-running', running);
    setVal('val-available', available);
    setVal('val-total', total);
    setVal('val-complete', d.completed_jobs ?? 0);
    setVal('val-failed', d.failed_jobs ?? 0);

    $id('sub-running').textContent = 'of ' + maxJobs + ' max';
    $id('sub-available').textContent = 'of ' + maxJobs + ' max';

    // Configuration
    setVal('val-version', d.version ?? '-');
    setVal('val-max-upload', d.max_upload_mb ?? '-');
    setVal('val-job-ttl', d.job_ttl_minutes ?? '-');

    $id('sub-build-date').textContent = 'built ' + (d.build_date ?? '-');

    // Key store
    setVal('val-sd-slots', d.sd_key_slots ?? '-');
    setVal('val-sealed-slots', d.sealed_key_slots ?? '-');

    // Update live indicator
    dot.className = 'refresh-dot live';
    label.textContent = 'Live \u2014 refreshes every 5s';
    errEl.style.display = 'none';
  } catch (err) {
    dot.className = 'refresh-dot error';
    label.textContent = 'Error';
    errEl.textContent = err.message;
    errEl.style.display = '';
  }
}

// ============================================================================
// Bootstrap
// ============================================================================

fetchStatus();
setInterval(fetchStatus, POLL_INTERVAL);
