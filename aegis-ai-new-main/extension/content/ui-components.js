/**
 * Aegis AI — UI Components (Phase 2 — Redesigned)
 *
 * Provides the overlay modal and loading spinner injected into ChatGPT.
 * Design: Modern dark enterprise aesthetic with glassmorphism accents.
 */

window.AegisUI = {

  // ── Loading Spinner ─────────────────────────────────────────────
  showLoader: () => {
    const existing = document.getElementById("aegis-modal-container");
    if (existing) existing.remove();

    const container = document.createElement("div");
    container.id = "aegis-modal-container";
    container.className = "aegis-overlay";

    const loader = document.createElement("div");
    loader.className = "aegis-loader-box";
    loader.innerHTML = `
      <div class="aegis-spinner"></div>
      <p class="aegis-loader-text">🛡️ Aegis AI is scanning your prompt...</p>
    `;

    container.appendChild(loader);
    document.body.appendChild(container);
  },

  hideLoader: () => {
    const container = document.getElementById("aegis-modal-container");
    if (container) container.remove();
  },

  // ── Main Modal ───────────────────────────────────────────────────
  createModal: (result, onCancel, onSubmitOriginal, onSubmitMasked) => {
    // Remove existing modal/loader if any
    const existing = document.getElementById("aegis-modal-container");
    if (existing) existing.remove();

    const isBlocked = result.action === "BLOCK";
    const riskScore = result.risk_score;

    // Risk tier
    let riskLabel, riskClass;
    if (riskScore >= 75) {
      riskLabel = "CRITICAL";
      riskClass = "risk-critical";
    } else if (riskScore >= 40) {
      riskLabel = "HIGH";
      riskClass = "risk-high";
    } else {
      riskLabel = "MEDIUM";
      riskClass = "risk-medium";
    }

    const container = document.createElement("div");
    container.id = "aegis-modal-container";
    container.className = "aegis-overlay";

    const modal = document.createElement("div");
    modal.className = "aegis-modal";

    // ── Header ───────────────────────────────────────────────────
    const header = document.createElement("div");
    header.className = `aegis-header ${riskClass}`;
    header.innerHTML = `
      <div class="aegis-header-left">
        <div class="aegis-logo">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
            <path d="M12 2L3 7V12C3 16.55 6.84 20.74 12 22C17.16 20.74 21 16.55 21 12V7L12 2Z" fill="currentColor" opacity="0.9"/>
          </svg>
        </div>
        <div>
          <div class="aegis-header-title">Aegis AI Security Alert</div>
          <div class="aegis-header-subtitle">${result.detections.length} sensitive pattern${result.detections.length !== 1 ? "s" : ""} detected</div>
        </div>
      </div>
      <div class="aegis-risk-chip ${riskClass}">
        <span class="aegis-risk-score">${riskScore}</span>
        <span class="aegis-risk-label">${riskLabel}</span>
      </div>
    `;

    // ── Body ─────────────────────────────────────────────────────
    const body = document.createElement("div");
    body.className = "aegis-body";

    // Description
    const desc = document.createElement("p");
    desc.className = "aegis-description";
    desc.innerHTML = isBlocked
      ? "<strong>Submission Blocked.</strong> Your prompt contains critically sensitive data. Enterprise policy prevents sending this to external AI tools."
      : "<strong>Sensitive data detected.</strong> We recommend the masked version — ChatGPT can still assist without the real data.";
    body.appendChild(desc);

    // Detections chips
    const chipsRow = document.createElement("div");
    chipsRow.className = "aegis-chips";
    result.detections.forEach(d => {
      const chip = document.createElement("div");
      chip.className = "aegis-chip";

      // Safely set text content (XSS safe)
      const typeSpan = document.createElement("span");
      typeSpan.className = "aegis-chip-type";
      typeSpan.textContent = d.type.toUpperCase().replace("_", " ");

      const valSpan = document.createElement("span");
      valSpan.className = "aegis-chip-value";
      // Truncate long values for display
      const displayVal = d.value.length > 30 ? d.value.substring(0, 27) + "..." : d.value;
      valSpan.textContent = `"${displayVal}"`;

      chip.appendChild(typeSpan);
      chip.appendChild(valSpan);
      chipsRow.appendChild(chip);
    });
    body.appendChild(chipsRow);

    // Prompt diff panels
    const diffContainer = document.createElement("div");
    diffContainer.className = "aegis-diff-container";

    const originalPane = document.createElement("div");
    originalPane.className = "aegis-diff-pane";

    const originalTitle = document.createElement("div");
    originalTitle.className = "aegis-diff-title";
    originalTitle.innerHTML = `<span class="aegis-dot dot-danger"></span> Original Prompt <span class="aegis-diff-warn">⚠ Contains sensitive data</span>`;
    originalPane.appendChild(originalTitle);

    const originalContent = document.createElement("div");
    originalContent.className = "aegis-diff-content original";
    originalContent.textContent = result.original_prompt; // Safe: textContent not innerHTML
    originalPane.appendChild(originalContent);
    diffContainer.appendChild(originalPane);

    if (!isBlocked) {
      const maskedPane = document.createElement("div");
      maskedPane.className = "aegis-diff-pane";

      const maskedTitle = document.createElement("div");
      maskedTitle.className = "aegis-diff-title";
      maskedTitle.innerHTML = `<span class="aegis-dot dot-success"></span> Safe Masked Version <span class="aegis-diff-safe">✓ Recommended</span>`;
      maskedPane.appendChild(maskedTitle);

      const maskedContent = document.createElement("div");
      maskedContent.className = "aegis-diff-content masked";
      maskedContent.textContent = result.masked_prompt; // Safe: textContent not innerHTML
      maskedPane.appendChild(maskedContent);
      diffContainer.appendChild(maskedPane);
    }

    body.appendChild(diffContainer);

    // ── Footer ───────────────────────────────────────────────────
    const footer = document.createElement("div");
    footer.className = "aegis-footer";

    const cancelBtn = document.createElement("button");
    cancelBtn.id = "aegis-btn-cancel";
    cancelBtn.className = "aegis-btn aegis-btn-ghost";
    cancelBtn.textContent = "Cancel & Edit";
    footer.appendChild(cancelBtn);

    if (!isBlocked) {
      const originalBtn = document.createElement("button");
      originalBtn.id = "aegis-btn-original";
      originalBtn.className = "aegis-btn aegis-btn-danger";
      originalBtn.textContent = "Submit Original (Risky)";
      footer.appendChild(originalBtn);

      const maskedBtn = document.createElement("button");
      maskedBtn.id = "aegis-btn-masked";
      maskedBtn.className = "aegis-btn aegis-btn-primary";
      maskedBtn.innerHTML = `<span>Submit Safely</span><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>`;
      footer.appendChild(maskedBtn);
    }

    // Assemble
    modal.appendChild(header);
    modal.appendChild(body);
    modal.appendChild(footer);
    container.appendChild(modal);
    document.body.appendChild(container);

    // ── Event Listeners ─────────────────────────────────────────
    cancelBtn.addEventListener("click", () => {
      container.remove();
      onCancel();
    });

    // Allow clicking backdrop to cancel (UX improvement)
    container.addEventListener("click", (e) => {
      if (e.target === container) {
        container.remove();
        onCancel();
      }
    });

    if (!isBlocked) {
      document.getElementById("aegis-btn-original").addEventListener("click", () => {
        container.remove();
        onSubmitOriginal();
      });

      document.getElementById("aegis-btn-masked").addEventListener("click", () => {
        container.remove();
        onSubmitMasked();
      });
    }
  },
};
