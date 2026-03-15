/**
 * Aegis AI — Background Service Worker
 * 
 * Handles API communication with the backend.
 */

const API_BASE_URL = "http://127.0.0.1:8000/api/v1";

// Default test user
const USER_ID = "usr_extension_123";

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.type === "ANALYZE_PROMPT") {
    handleAnalyzePrompt(request.payload, sendResponse);
    return true; // Keep message channel open for async response
  }

  if (request.type === "USER_CHOICE") {
    handleUserChoice(request.payload, sendResponse);
    return true;
  }
});

async function handleAnalyzePrompt(payload, sendResponse) {
  try {
    console.log("[Aegis Background] Calling API:", `${API_BASE_URL}/analyze-and-mask`);
    console.log("[Aegis Background] Prompt:", payload.prompt.substring(0, 50) + "...");

    const response = await fetch(`${API_BASE_URL}/analyze-and-mask`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        user_id: USER_ID,
        platform: "chatgpt",
        prompt: payload.prompt,
        url: payload.url || "https://chatgpt.com",
        timestamp: new Date().toISOString()
      })
    });

    if (!response.ok) {
      const errorText = await response.text();
      console.error("[Aegis Background] API error:", response.status, errorText);
      throw new Error(`API error: ${response.status}`);
    }

    const data = await response.json();
    console.log("[Aegis Background] API response:", {
      action: data.action,
      risk_score: data.risk_score,
      detections: data.detections?.length || 0,
      masked_preview: data.masked_prompt?.substring(0, 50)
    });

    // Update local stats
    updateStats(data);

    sendResponse({ success: true, data });
  } catch (error) {
    console.error("[Aegis Background] Analysis failed:", error);
    sendResponse({ success: false, error: error.message });
  }
}

async function handleUserChoice(payload, sendResponse) {
  try {
    console.log("[Aegis Background] Logging user choice:", payload.choice);

    const response = await fetch(`${API_BASE_URL}/logs/${payload.logId}/choice`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        user_choice: payload.choice
      })
    });

    if (!response.ok) {
      console.warn("[Aegis Background] Choice logging failed, but continuing");
    }

    sendResponse({ success: response.ok });
  } catch (error) {
    console.error("[Aegis Background] Choice logging failed:", error);
    sendResponse({ success: false, error: error.message });
  }
}

function updateStats(analysisResult) {
  chrome.storage.local.get({
    aegis_scanned: 0,
    aegis_masked: 0,
    aegis_blocked: 0,
  }, (stats) => {
    stats.aegis_scanned++;

    if (analysisResult.action === "OFFER_MASKED") {
      stats.aegis_masked++;
    } else if (analysisResult.action === "BLOCK") {
      stats.aegis_blocked++;
    }

    chrome.storage.local.set(stats);
    console.log("[Aegis Background] Stats updated:", stats);
  });
}