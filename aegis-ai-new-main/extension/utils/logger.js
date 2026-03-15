/**
 * Aegis AI — Logger Utility
 *
 * Provides consistent, prefixed console logging with severity levels.
 * Loaded first in the content script chain (see manifest.json).
 */

const AegisLogger = (() => {
  const PREFIX = "[AegisAI]";
  const ENABLED = true; // Flip to false for production

  return {
    info: (...args) => ENABLED && console.log(`${PREFIX} ℹ️`, ...args),
    warn: (...args) => ENABLED && console.warn(`${PREFIX} ⚠️`, ...args),
    error: (...args) => console.error(`${PREFIX} ❌`, ...args), // always on
    debug: (...args) => ENABLED && console.debug(`${PREFIX} 🔍`, ...args),
  };
})();
