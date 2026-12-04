/**
 * `shannon agy-login` command — one-time interactive OAuth authentication for
 * the in-container Antigravity CLI (`agy`) backend.
 *
 * Launches an interactive worker container with `SSH_CONNECTION=1` and a mounted
 * host auth directory (`~/.shannon/agy-auth` by default) so `agy` prints a login
 * URL, accepts the pasted authorization code from the user's host browser, and
 * persists the OAuth session back to the host for subsequent headless scans.
 */

import fs from 'node:fs';
import { ensureDocker, ensureImage, runAgyLoginContainer } from '../docker.js';
import { hasAgyAuthDirState, loadEnv, resolveHostAgyAuthDir } from '../env.js';
import { fail } from '../errors.js';
import { initHome } from '../home.js';
import { commandPrefix } from '../mode.js';
import { getVersion } from '../version.js';

export function agyLogin(): void {
  initHome();
  loadEnv();
  ensureDocker();

  const version = getVersion();
  ensureImage(version);

  const authDir = resolveHostAgyAuthDir();
  fs.mkdirSync(authDir, { recursive: true, mode: 0o700 });

  console.log('');
  console.log('Starting Antigravity CLI (agy) login inside the Shannon worker container...');
  console.log(`Auth directory: ${authDir}`);
  console.log('1. Choose your login method (Google OAuth or Google Cloud project).');
  console.log('2. Open the printed URL in your browser and paste the authorization code back here.');
  console.log('3. Once signed in, type /exit (or press Ctrl+D twice) to finish.');
  console.log('');

  const exitCode = runAgyLoginContainer(version, authDir);
  if (exitCode !== 0) {
    fail(`agy login exited with status ${exitCode}.`);
  }

  if (!hasAgyAuthDirState()) {
    fail(
      `No agy credentials were saved to ${authDir}.`,
      `Re-run '${commandPrefix()} agy-login' and complete sign-in before exiting.`,
    );
  }

  console.log('');
  console.log(`Saved agy credentials to ${authDir}.`);
  console.log(`Run a scan with: SHANNON_AI_MODEL=agy:gemini-4-neon-high ${commandPrefix()} start -u <url> -r <repo>`);
}
