/**
 * timing.js
 * ----------------------------------------------------------------------------
 * Nmap-inspired timing templates (-T0 to -T5) for controlling scanner speed,
 * concurrency, delays, and timeouts.
 * ----------------------------------------------------------------------------
 */

export const TIMING_PROFILES = {
  0: { // Paranoid (maximum stealth, extremely slow)
    name: 'Paranoid',
    threads: 1,
    delay: 5000,
    timeout: 15000,
    retries: 0
  },
  1: { // Sneaky (slow, stealth-oriented)
    name: 'Sneaky',
    threads: 1,
    delay: 2000,
    timeout: 10000,
    retries: 1
  },
  2: { // Polite (reduces load on target)
    name: 'Polite',
    threads: 2,
    delay: 1000,
    timeout: 8000,
    retries: 1
  },
  3: { // Normal (default balanced behavior)
    name: 'Normal',
    threads: 5,
    delay: 0,
    timeout: 5000,
    retries: 2
  },
  4: { // Aggressive (faster scanning, higher resource usage)
    name: 'Aggressive',
    threads: 15,
    delay: 0,
    timeout: 3000,
    retries: 2
  },
  5: { // Insane (maximum speed, highly noisy)
    name: 'Insane',
    threads: 30,
    delay: 0,
    timeout: 2000,
    retries: 3
  }
};

/**
 * Resolves a timing level (0-5) into a comprehensive options configuration object.
 */
export function getTimingConfig(level = 3) {
  // NOTE: `parseInt(level) || 3` used to turn -T 0 (Paranoid) into 3
  // (Normal), because 0 is falsy — the opposite of what a user asking for
  // maximum stealth wants. Only a non-numeric value falls back to 3 now.
  const parsed = parseInt(level, 10);
  const normalizedLevel = Number.isNaN(parsed) ? 3 : Math.max(0, Math.min(5, parsed));
  return TIMING_PROFILES[normalizedLevel];
}