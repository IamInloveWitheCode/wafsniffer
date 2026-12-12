import { logger } from '../../src/logger.js';

describe('logger - concurrency-safe target tracking (regression)', () => {
  beforeEach(() => {
    logger.activeTargets.clear();
  });

  test('REGRESSION: tracks multiple simultaneously in-flight targets without one overwriting another', () => {
    logger.addActiveTarget('https://a.com');
    logger.addActiveTarget('https://b.com');
    logger.addActiveTarget('https://c.com');

    expect(logger.activeTargets.has('https://a.com')).toBe(true);
    expect(logger.activeTargets.has('https://b.com')).toBe(true);
    expect(logger.activeTargets.has('https://c.com')).toBe(true);
    expect(logger.activeTargets.size).toBe(3);
  });

  test('removeActiveTarget only removes the specified target, leaving others intact', () => {
    logger.addActiveTarget('https://a.com');
    logger.addActiveTarget('https://b.com');
    logger.removeActiveTarget('https://a.com');

    expect(logger.activeTargets.has('https://a.com')).toBe(false);
    expect(logger.activeTargets.has('https://b.com')).toBe(true);
  });
});
