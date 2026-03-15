/**
 * Aegis AI — Main Content Script (Phase 2 — Improved)
 *
 * Orchestrates DOM detection, Superagent-backed API calls via Service Worker,
 * and the redesigned Modal UI.
 */

let isAnalyzing = false;
let bypassInterceptionNext = false;

function initAegis() {
  console.log("🛡️ Aegis AI Protection Active");

  // Delegate events at document level — survives React re-renders
  document.addEventListener("keydown", handleKeydown, { capture: true });
  document.addEventListener("click", handleClick, { capture: true });
}

function handleKeydown(e) {
  if (e.key === "Enter" && !e.shiftKey) {
    const inputArea = window.AegisDetector.findPromptTextarea();
    if (inputArea && inputArea.contains(e.target)) {
      interceptSubmission(e, inputArea);
    }
  }
}

function handleClick(e) {
  const sendBtn = window.AegisDetector.findSendButton();
  if (sendBtn && (sendBtn === e.target || sendBtn.contains(e.target))) {
    const inputArea = window.AegisDetector.findPromptTextarea();
    if (inputArea) {
      interceptSubmission(e, inputArea);
    }
  }
}

async function interceptSubmission(event, inputArea) {
  // If this is the synthetic re-submit after user chose masked/original, let it through
  if (bypassInterceptionNext) {
    bypassInterceptionNext = false;
    return;
  }

  // Drop events while a modal is open / API is in-flight
  if (isAnalyzing) {
    event.preventDefault();
    event.stopPropagation();
    return;
  }

  const text = window.AegisDetector.extractText(inputArea);
  if (!text || text.trim().length === 0) return;

  // Block ChatGPT from submitting
  event.preventDefault();
  event.stopPropagation();

  isAnalyzing = true;

  // Show loading spinner while waiting for Superagent analysis
  window.AegisUI.showLoader();

  try {
    const response = await chrome.runtime.sendMessage({
      type: "ANALYZE_PROMPT",
      payload: {
        prompt: text,
        url: window.location.href,
      },
    });

    // Hide loader
    window.AegisUI.hideLoader();

    if (!response || !response.success) {
      console.warn("[Aegis] API unavailable — allowing submission.");
      isAnalyzing = false;
      forceSubmit(inputArea);
      return;
    }

    const result = response.data;
    const logId  = result.log_id;

    if (result.action === "ALLOW") {
      // Safe prompt — submit silently
      isAnalyzing = false;
      forceSubmit(inputArea);
      return;
    }

    // Show comparison / block modal
    window.AegisUI.createModal(
      result,
      // ── Cancel ────────────────────────────────────────────
      () => {
        isAnalyzing = false;
        logChoice(logId, "CANCELLED");
      },
      // ── Submit Original ────────────────────────────────────
      () => {
        isAnalyzing = false;
        logChoice(logId, "SUBMITTED_ORIGINAL");
        forceSubmit(inputArea);
      },
      // ── Submit Masked ──────────────────────────────────────
      () => {
        isAnalyzing = false;
        logChoice(logId, "SUBMITTED_MASKED");
        window.AegisDetector.setText(inputArea, result.masked_prompt);
        // Brief delay so React can reconcile the state change before clicking send
        setTimeout(() => forceSubmit(inputArea), 80);
      }
    );

  } catch (error) {
    window.AegisUI.hideLoader();
    console.error("[Aegis] Interception error:", error);
    isAnalyzing = false;
    forceSubmit(inputArea); // Fail open — don't block the user
  }
}

function forceSubmit(inputArea) {
  bypassInterceptionNext = true;

  // 1. Prefer clicking the send button
  const sendBtn = window.AegisDetector.findSendButton();
  if (sendBtn && !sendBtn.disabled) {
    sendBtn.click();
    return;
  }

  // 2. Fallback: dispatch Enter key on the input
  inputArea.dispatchEvent(
    new KeyboardEvent("keydown", {
      key: "Enter",
      code: "Enter",
      keyCode: 13,
      which: 13,
      bubbles: true,
      cancelable: true,
    })
  );
}

function logChoice(logId, choice) {
  if (!logId) return;
  chrome.runtime.sendMessage({
    type: "USER_CHOICE",
    payload: { logId, choice },
  });
}

// ── Start the extension ────────────────────────────────────────
initAegis();
