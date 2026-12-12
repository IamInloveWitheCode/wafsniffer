import { PassThrough } from 'node:stream';
import { confirmAuthorization, DISCLAIMER } from '../../src/ethics.js';

/** A writable stream that just buffers everything written to it, for assertions. */
function makeSink() {
  const chunks = [];
  const stream = new PassThrough();
  stream.on('data', (chunk) => chunks.push(chunk.toString()));
  return { stream, getOutput: () => chunks.join('') };
}

describe('ethics.js - confirmAuthorization', () => {
  test('flagProvided:true returns true immediately, WITHOUT reading any input (no prompt)', async () => {
    // Input stream deliberately never gets any data written to it — if the
    // implementation incorrectly tried to prompt anyway, this would hang
    // forever and the test would time out, catching the bug.
    const input = new PassThrough();
    const { stream: output } = makeSink();
    const result = await confirmAuthorization({ flagProvided: true, input, output });
    expect(result).toBe(true);
  });

  test('interactive:false with no flag refuses immediately, without touching input', async () => {
    const input = new PassThrough();
    const { stream: output } = makeSink();
    const result = await confirmAuthorization({ flagProvided: false, interactive: false, input, output });
    expect(result).toBe(false);
  });

  test('PREVIOUSLY UNTESTED: interactive path resolves true on "yes"', async () => {
    const input = new PassThrough();
    const { stream: output, getOutput } = makeSink();
    const promise = confirmAuthorization({ flagProvided: false, interactive: true, input, output });
    input.write('yes\n');
    const result = await promise;
    expect(result).toBe(true);
    expect(getOutput()).toContain('ACTIVE reconnaissance'); // disclaimer was actually shown
  });

  test('PREVIOUSLY UNTESTED: interactive path refuses on "no" (or anything other than yes)', async () => {
    const input = new PassThrough();
    const { stream: output } = makeSink();
    const promise = confirmAuthorization({ flagProvided: false, interactive: true, input, output });
    input.write('no\n');
    const result = await promise;
    expect(result).toBe(false);
  });

  test('PREVIOUSLY UNTESTED: refuses on empty input (just pressing enter)', async () => {
    const input = new PassThrough();
    const { stream: output } = makeSink();
    const promise = confirmAuthorization({ flagProvided: false, interactive: true, input, output });
    input.write('\n');
    const result = await promise;
    expect(result).toBe(false);
  });

  test('PREVIOUSLY UNTESTED: accepts "yes" case-insensitively and with surrounding whitespace', async () => {
    for (const variant of ['YES\n', 'Yes\n', '  yes  \n', 'yes \n']) {
      const input = new PassThrough();
      const { stream: output } = makeSink();
      const promise = confirmAuthorization({ flagProvided: false, interactive: true, input, output });
      input.write(variant);
      expect(await promise).toBe(true);
    }
  });

  test('PREVIOUSLY UNTESTED: does NOT accept a substring/prefix match like "yesish" or "yes please"', async () => {
    for (const variant of ['yesish\n', 'yes please\n', 'y\n']) {
      const input = new PassThrough();
      const { stream: output } = makeSink();
      const promise = confirmAuthorization({ flagProvided: false, interactive: true, input, output });
      input.write(variant);
      expect(await promise).toBe(false);
    }
  });
});

describe('ethics.js - DISCLAIMER content', () => {
  test('mentions the specific active-recon behaviors this tool performs', () => {
    expect(DISCLAIMER).toMatch(/WAF/i);
    expect(DISCLAIMER).toMatch(/TLS/i);
    expect(DISCLAIMER).toMatch(/CIDR|IP range/i);
  });
});
