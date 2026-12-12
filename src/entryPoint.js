/**
 * Is the module at `metaUrl` the script Node was started with?
 *
 * Node resolves `node src/cli` to src/cli.js, but process.argv[1] keeps the
 * name as typed, so a plain path comparison failed and the tool silently did
 * nothing and exited 0 (v2.16.2, external review) — dangerous in CI, where
 * `--fail-on` then "passes" without scanning. The extensions Node tries are
 * checked too; realpath makes symlinks (npm link) and Windows paths compare
 * correctly.
 */
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

export function isEntryPoint(metaUrl, argv1 = process.argv[1]) {
  if (!argv1) return false;
  let self;
  try {
    self = fs.realpathSync(fileURLToPath(metaUrl));
  } catch {
    return false;
  }
  for (const candidate of [argv1, `${argv1}.js`, `${argv1}.mjs`]) {
    try {
      if (fs.realpathSync(candidate) === self) return true;
    } catch {
      /* try the next form */
    }
  }
  return false;
}
