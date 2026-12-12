/** @type {import('jest').Config} */
export default {
  testEnvironment: 'node',
  testMatch: ['**/test/jest/**/*.test.js'],
  transform: {},
  // `npm run test:coverage` (also run in CI). The JARM fingerprint code in
  // src/intel/fingerprint/ is tested by the separate node:test suite
  // (`npm run test:fingerprint`), so it is left out of Jest's numbers rather
  // than counted as untested.
  collectCoverageFrom: ['src/**/*.js', '!src/intel/fingerprint/**'],
  // A floor a little below the measured values: coverage may grow, but a
  // change that removes tests (or adds untested code) fails CI.
  coverageThreshold: {
    global: { statements: 79, branches: 72, functions: 82, lines: 80 }
  }
};
