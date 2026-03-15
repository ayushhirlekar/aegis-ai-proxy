/**
 * Aegis AI — Popup Script (Phase 2)
 * Reads session stats from chrome.storage.local and populates the UI.
 */

document.addEventListener("DOMContentLoaded", () => {
  loadStats();

  // Open dashboard in a new tab
  document.getElementById("btn-dashboard")?.addEventListener("click", () => {
    chrome.tabs.create({ url: "http://localhost:3000/dashboard" });
  });

  // Reset stats
  document.getElementById("btn-reset")?.addEventListener("click", () => {
    chrome.storage.local.set({
      aegis_scanned: 0,
      aegis_masked: 0,
      aegis_blocked: 0,
    }, () => loadStats());
  });
});

function loadStats() {
  chrome.storage.local.get(
    { aegis_scanned: 0, aegis_masked: 0, aegis_blocked: 0 },
    (stats) => {
      setEl("stat-scanned", stats.aegis_scanned);
      setEl("stat-masked",  stats.aegis_masked);
      setEl("stat-blocked", stats.aegis_blocked);
    }
  );
}

function setEl(id, value) {
  const el = document.getElementById(id);
  if (el) el.textContent = value;
}
