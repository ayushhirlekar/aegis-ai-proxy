/**
 * Aegis AI — ChatGPT DOM Detector (Phase 2 — Improved & Hardened)
 *
 * Provides robust, multi-strategy detection for ChatGPT's prompt textarea
 * and the send button, with improved React state synchronization.
 */

window.AegisDetector = {

  /**
   * Find the active prompt input area across different ChatGPT UI versions
   */
  findPromptTextarea: () => {
    // Strategy 1: Standard id used by ChatGPT
    const byId = document.getElementById("prompt-textarea");
    if (byId && window.AegisDetector._isVisible(byId)) return byId;

    // Strategy 2: Find the active contenteditable div (ChatGPT current DOM)
    const allEditable = document.querySelectorAll('div[contenteditable="true"]');
    for (const el of allEditable) {
      if (window.AegisDetector._isVisible(el) && window.AegisDetector._isReasonablySized(el)) {
        return el;
      }
    }

    // Strategy 3: ProseMirror editor (used in some ChatGPT versions)
    const proseMirror = document.querySelector(".ProseMirror");
    if (proseMirror && window.AegisDetector._isVisible(proseMirror)) return proseMirror;

    // Strategy 4: Look for role="textbox"
    const textbox = document.querySelector('[role="textbox"]');
    if (textbox && window.AegisDetector._isVisible(textbox)) return textbox;

    // Strategy 5: Standard textarea fallback
    const textarea = document.querySelector("textarea[placeholder]");
    if (textarea && window.AegisDetector._isVisible(textarea)) return textarea;

    console.warn("[Aegis Detector] Could not find prompt textarea");
    return null;
  },

  /**
   * Find the send/submit button
   */
  findSendButton: () => {
    // Strategy 1: data-testid attribute (most reliable)
    const byTestId = document.querySelector('button[data-testid="send-button"]');
    if (byTestId && !byTestId.disabled) return byTestId;

    // Strategy 2: aria-label patterns
    const byAriaLabel = document.querySelector('button[aria-label*="Send"], button[aria-label*="send"]');
    if (byAriaLabel && !byAriaLabel.disabled) return byAriaLabel;

    // Strategy 3: Look for submit button near the input area
    const inputArea = window.AegisDetector.findPromptTextarea();
    if (inputArea) {
      const form = inputArea.closest("form");
      if (form) {
        const submitBtn = form.querySelector('button[type="submit"]');
        if (submitBtn && !submitBtn.disabled) return submitBtn;

        // Try last button in form
        const allButtons = Array.from(form.querySelectorAll("button"));
        const visibleButtons = allButtons.filter(btn =>
          !btn.disabled && window.AegisDetector._isVisible(btn)
        );
        if (visibleButtons.length > 0) {
          return visibleButtons[visibleButtons.length - 1];
        }
      }
    }

    // Strategy 4: Find button with SVG path that looks like a send icon
    const buttons = document.querySelectorAll("button");
    for (const btn of buttons) {
      if (btn.disabled) continue;
      const svg = btn.querySelector("svg");
      if (svg && window.AegisDetector._isVisible(btn)) {
        // ChatGPT send buttons typically have a specific SVG structure
        const path = svg.querySelector("path");
        if (path) return btn;
      }
    }

    console.warn("[Aegis Detector] Could not find send button");
    return null;
  },

  /**
   * Extract text from the input element
   */
  extractText: (element) => {
    if (!element) return "";

    // Standard textarea / input
    if (element.tagName === "TEXTAREA" || element.tagName === "INPUT") {
      return element.value.trim();
    }

    // ContentEditable div — use innerText for accurate content
    // Fallback to textContent if innerText is not available
    const text = element.innerText || element.textContent || "";
    return text.trim();
  },

  /**
   * Set text in the input element and trigger React events
   * This is the most critical function for proper React integration
   */
  setText: (element, text) => {
    if (!element) {
      console.error("[Aegis Detector] Cannot set text on null element");
      return false;
    }

    console.log("[Aegis Detector] Setting text:", text.substring(0, 50) + "...");

    try {
      if (element.tagName === "TEXTAREA" || element.tagName === "INPUT") {
        // Method 1: Use native setter to bypass React's controlled component
        window.AegisDetector._setInputValue(element, text);
      } else {
        // Method 2: ContentEditable (div with contenteditable="true")
        window.AegisDetector._setContentEditableValue(element, text);
      }

      // Trigger React synthetic events
      window.AegisDetector._triggerReactEvents(element);

      return true;
    } catch (error) {
      console.error("[Aegis Detector] Error setting text:", error);
      return false;
    }
  },

  /**
   * Set value on input/textarea using native descriptor
   */
  _setInputValue: (element, value) => {
    const descriptor = Object.getOwnPropertyDescriptor(
      element.tagName === "TEXTAREA"
        ? HTMLTextAreaElement.prototype
        : HTMLInputElement.prototype,
      "value"
    );

    if (descriptor && descriptor.set) {
      descriptor.set.call(element, value);
    } else {
      element.value = value;
    }
  },

  /**
   * Set value on contenteditable div
   */
  _setContentEditableValue: (element, text) => {
    // Clear existing content
    element.innerText = text;

    // Move cursor to end
    try {
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(element);
      range.collapse(false); // Collapse to end
      selection.removeAllRanges();
      selection.addRange(range);
    } catch (error) {
      console.warn("[Aegis Detector] Could not set cursor position:", error);
    }
  },

  /**
   * Trigger all necessary events for React to pick up the change
   */
  _triggerReactEvents: (element) => {
    const events = [
      new Event("input", { bubbles: true, cancelable: true }),
      new Event("change", { bubbles: true, cancelable: true }),
      new InputEvent("input", { bubbles: true, cancelable: true, inputType: "insertText" }),
    ];

    events.forEach(event => {
      try {
        element.dispatchEvent(event);
      } catch (error) {
        console.warn("[Aegis Detector] Error dispatching event:", error);
      }
    });

    // Also trigger on parent elements for React event bubbling
    let parent = element.parentElement;
    let depth = 0;
    while (parent && depth < 3) {
      try {
        parent.dispatchEvent(new Event("input", { bubbles: true }));
      } catch (error) {
        // Ignore errors on parent elements
      }
      parent = parent.parentElement;
      depth++;
    }
  },

  /**
   * Check if element is visible
   */
  _isVisible: (element) => {
    if (!element) return false;
    const rect = element.getBoundingClientRect();
    const style = window.getComputedStyle(element);

    return (
      rect.width > 0 &&
      rect.height > 0 &&
      style.display !== "none" &&
      style.visibility !== "hidden" &&
      style.opacity !== "0"
    );
  },

  /**
   * Check if element has reasonable size for a text input
   */
  _isReasonablySized: (element) => {
    const rect = element.getBoundingClientRect();
    return rect.width > 100 && rect.height > 20;
  },

  /**
   * Wait for element to be ready (used after setting text)
   */
  waitForReady: (element, timeout = 1000) => {
    return new Promise((resolve) => {
      const startTime = Date.now();

      const check = () => {
        if (Date.now() - startTime > timeout) {
          resolve(false);
          return;
        }

        // For textarea/input, check if value is set
        if (element.tagName === "TEXTAREA" || element.tagName === "INPUT") {
          if (element.value && element.value.trim().length > 0) {
            resolve(true);
            return;
          }
        } else {
          // For contenteditable, check if text content is set
          if (element.innerText && element.innerText.trim().length > 0) {
            resolve(true);
            return;
          }
        }

        setTimeout(check, 50);
      };

      check();
    });
  },
};