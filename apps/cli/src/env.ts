/**
 * Environment variable loading and credential validation.
 *
 * Local mode: loads ./.env via dotenv.
 * NPX mode: fills gaps from ~/.shannon/config.toml (no .env).
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import dotenv from 'dotenv';
import { resolveConfig } from './config/resolver.js';
import { commandPrefix, getMode } from './mode.js';
import {
  CURATED_PROVIDERS,
  type CuratedProviderId,
  GENERIC_API_KEY_ENV,
  isAgyProvider,
  isCuratedProvider,
  PROVIDER_API_KEY_ENV,
  PROVIDER_CREDENTIAL_HINT,
  PROVIDER_EXTRA_ENV,
  resolveModelSpec,
} from './model-spec.js';
import { AGENT_TIMEOUT_ENV, MAX_CONCURRENCY_ENV } from './run-limits.js';

/**
 * Variables forwarded to every worker container regardless of provider. Each is
 * forwarded only when set, so an unused one never appears in the container.
 * SHANNON_AI_API_KEY rides along because it is provider-neutral.
 */
const COMMON_FORWARD_VARS = [
  'SHANNON_AI_MODEL',
  'SHANNON_AI_BASE_URL',
  // Opt-in debug flag: when set, the worker persists a bounded, sanitized snippet of a failed
  // provider turn's raw error message to error.log. Off by default; provider prose stays out of
  // durable state unless an operator deliberately enables it for a diagnosis.
  'SHANNON_DEBUG_PROVIDER_ERRORS',
  GENERIC_API_KEY_ENV,
  MAX_CONCURRENCY_ENV,
  AGENT_TIMEOUT_ENV,
] as const;

/**
 * Credential variables for one provider. Only the selected provider's entries are
 * forwarded, so a key for an unused provider never enters the scan container. An
 * uncurated provider has none — it relies on the common SHANNON_AI_API_KEY.
 */
function providerForwardVars(providerId: string): readonly string[] {
  if (!isCuratedProvider(providerId)) return [];
  return [...PROVIDER_API_KEY_ENV[providerId], ...PROVIDER_EXTRA_ENV[providerId]];
}

/** Parse a user-facing boolean env var: `1`/`true` (any case) true, `0`/`false`/empty false, else the default. */
export function envBool(name: string, defaultValue: boolean): boolean {
  const raw = process.env[name]?.trim().toLowerCase();
  if (raw === undefined || raw === '') return defaultValue;
  if (raw === '1' || raw === 'true') return true;
  if (raw === '0' || raw === 'false') return false;
  return defaultValue;
}

const USE_PI_AUTH_ENV = 'SHANNON_USE_PI_AUTH';

/** Where the host's auth.json is mounted: pi's standard location (worker HOME is /tmp), read natively. */
export const PI_AUTH_CONTAINER_PATH = '/tmp/.pi/agent/auth.json';

/** Where the host's persisted agy OAuth directory is mounted inside the worker container. */
export const AGY_AUTH_CONTAINER_DIR = '/tmp/.agy-auth';

/** Where the host's Google Cloud ADC JSON file is mounted when AGY_ADC_AUTH=true. */
export const AGY_ADC_CONTAINER_PATH = '/tmp/.config/gcloud/application_default_credentials.json';

const AGY_FORWARD_VARS = [
  'SHANNON_AGY_EFFORT',
  'SHANNON_AGY_AUTH_MODE',
  'GEMINI_API_KEY',
  'GOOGLE_GEMINI_BASE_URL',
  'AGY_ADC_AUTH',
  'GOOGLE_CLOUD_QUOTA_PROJECT',
  'GOOGLE_CLOUD_LOCATION',
] as const;

export type AgyAuthMode = 'oauth' | 'gemini-api-key' | 'adc';

/** Host path to pi's credential file. */
export function resolveHostPiAuthPath(): string {
  return path.join(os.homedir(), '.pi', 'agent', 'auth.json');
}

/** Host directory persisting container agy OAuth state (~/.shannon/agy-auth by default). */
export function resolveHostAgyAuthDir(): string {
  const override = process.env.SHANNON_AGY_AUTH_DIR?.trim();
  if (override) return path.resolve(override);
  return path.join(os.homedir(), '.shannon', 'agy-auth');
}

/** Host path to Google Cloud Application Default Credentials JSON. */
export function resolveHostAdcPath(): string {
  const explicit = process.env.GOOGLE_APPLICATION_CREDENTIALS?.trim();
  if (explicit) return path.resolve(explicit);
  return path.join(os.homedir(), '.config', 'gcloud', 'application_default_credentials.json');
}

export function resolveAgyAuthMode(): AgyAuthMode {
  const explicit = process.env.SHANNON_AGY_AUTH_MODE?.trim().toLowerCase();
  if (explicit === 'gemini-api-key' || explicit === 'adc' || explicit === 'oauth') {
    return explicit;
  }
  if (process.env.GEMINI_API_KEY?.trim()) return 'gemini-api-key';
  if (process.env.AGY_ADC_AUTH?.trim().toLowerCase() === 'true') return 'adc';
  return 'oauth';
}

export function hasAgyAuthDirState(): boolean {
  const dir = resolveHostAgyAuthDir();
  if (!fs.existsSync(dir)) return false;
  const geminiDir = path.join(dir, '.gemini');
  const checkDir = fs.existsSync(geminiDir) ? geminiDir : dir;
  try {
    return fs.readdirSync(checkDir).length > 0;
  } catch {
    return false;
  }
}

export function hasAgyCredentials(): boolean {
  const mode = resolveAgyAuthMode();
  if (mode === 'gemini-api-key') return Boolean(process.env.GEMINI_API_KEY?.trim());
  if (mode === 'adc') return fs.existsSync(resolveHostAdcPath());
  return hasAgyAuthDirState();
}

export function piAuthFlagEnabled(): boolean {
  return envBool(USE_PI_AUTH_ENV, false);
}

/** Opted into pi auth via the flag, and the auth file exists to mount. */
export function shouldUsePiAuth(): boolean {
  return piAuthFlagEnabled() && fs.existsSync(resolveHostPiAuthPath());
}

/**
 * Load credentials into process.env.
 * Local mode: loads ./.env via dotenv.
 * NPX mode: fills gaps from ~/.shannon/config.toml.
 * Exported env vars always take precedence in both modes.
 */
export function loadEnv(): void {
  if (getMode() === 'local') {
    dotenv.config({ path: '.env', quiet: true });
  } else {
    resolveConfig();
  }
}

/**
 * Build `-e` flags for docker run. Forwards the common vars plus only the
 * selected provider's credentials, passed by name (`-e KEY`) so secret values
 * stay out of the `docker run` argv; docker inherits them from this process's env.
 */
export function buildEnvFlags(): string[] {
  const flags: string[] = ['-e', 'TEMPORAL_ADDRESS=shannon-temporal:7233'];

  const spec = resolveModelSpec();
  const providerVars =
    typeof spec === 'string'
      ? []
      : isAgyProvider(spec.providerId)
        ? AGY_FORWARD_VARS
        : providerForwardVars(spec.providerId);

  for (const key of [...COMMON_FORWARD_VARS, ...providerVars]) {
    if (process.env[key]) {
      flags.push('-e', key);
    }
  }

  return flags;
}

interface CredentialValidation {
  valid: boolean;
  error?: string;
}

/**
 * Whether the shell environment already carries a usable credential — the host's
 * pi login, or an API key for the selected provider. Reads process.env only.
 */
export function hasExportedCredentials(): boolean {
  if (shouldUsePiAuth()) return true;
  const spec = resolveModelSpec();
  if (typeof spec === 'string') return false;
  if (isAgyProvider(spec.providerId)) return hasAgyCredentials();
  return hasCredential(spec.providerId);
}

/** Whether a curated provider has its own named credential set (API key plus any extra var). */
function hasNamedCredential(providerId: CuratedProviderId): boolean {
  const apiKeys = PROVIDER_API_KEY_ENV[providerId];
  if (!apiKeys.some((name) => Boolean(process.env[name]))) return false;
  return PROVIDER_EXTRA_ENV[providerId].every((name) => Boolean(process.env[name]));
}

/** Whether the selected provider has a credential. Bedrock needs its AWS_ vars; the generic key never stands in for it. */
function hasCredential(providerId: string): boolean {
  if (providerId === 'amazon-bedrock') return hasNamedCredential('amazon-bedrock');
  if (isCuratedProvider(providerId) && hasNamedCredential(providerId)) return true;
  return Boolean(process.env[GENERIC_API_KEY_ENV]);
}

/** Curated providers with a named credential. The generic key is neutral, so it never counts toward ambiguity. */
function configuredProviders(): CuratedProviderId[] {
  return CURATED_PROVIDERS.filter((providerId) => hasNamedCredential(providerId));
}

/** Whether SHANNON_AI_MODEL was set by the user, rather than falling back to the default. */
function modelExplicitlySelected(): boolean {
  return Boolean(process.env.SHANNON_AI_MODEL?.trim());
}

/**
 * Explain why the selected provider has no usable credential. With no model chosen
 * the provider is only the default (anthropic), so the real state is "nothing
 * configured" — or, if another provider's key is set, an unselected model.
 */
function describeMissingCredential(providerId: string): string {
  if (modelExplicitlySelected()) {
    const requirement = isCuratedProvider(providerId) ? PROVIDER_CREDENTIAL_HINT[providerId] : GENERIC_API_KEY_ENV;
    const hint =
      getMode() === 'local'
        ? `Set ${requirement} in .env or export it.`
        : `Export the variables or run 'npx @keygraph/shannon setup'.`;
    return `No credentials found for provider "${providerId}". ${hint}`;
  }

  const [provider] = configuredProviders();
  if (provider) {
    return `A credential for "${provider}" is set, but no model is selected. Set SHANNON_AI_MODEL=${provider}:<model-id> to use it.`;
  }

  const hint =
    getMode() === 'local'
      ? 'Set a provider API key in .env (for example ANTHROPIC_API_KEY).'
      : "Run 'npx @keygraph/shannon setup' to get started.";
  return `No credentials configured. ${hint}`;
}

/**
 * Validate that the model selection parses and its provider has a credential.
 * Runs before any Docker work so mistakes fail immediately.
 */
export function validateCredentials(): CredentialValidation {
  // 1. Model selection must parse into a provider and model id
  const spec = resolveModelSpec();
  if (typeof spec === 'string') {
    return { valid: false, error: spec };
  }

  // Agy backend: authenticates inside the container via OAuth mount, GEMINI_API_KEY, or ADC.
  if (isAgyProvider(spec.providerId)) {
    const mode = resolveAgyAuthMode();
    if (mode === 'gemini-api-key') {
      if (!process.env.GEMINI_API_KEY?.trim()) {
        return {
          valid: false,
          error: 'SHANNON_AGY_AUTH_MODE=gemini-api-key requires GEMINI_API_KEY to be set.',
        };
      }
      return { valid: true };
    }
    if (mode === 'adc') {
      const adcPath = resolveHostAdcPath();
      if (!fs.existsSync(adcPath)) {
        return {
          valid: false,
          error: `AGY_ADC_AUTH=true requires Google Cloud ADC credentials at ${adcPath}. Run 'gcloud auth application-default login'.`,
        };
      }
      return { valid: true };
    }
    const authDir = resolveHostAgyAuthDir();
    if (!hasAgyAuthDirState()) {
      return {
        valid: false,
        error:
          `No agy OAuth credentials found in ${authDir}.\n` +
          `Run '${commandPrefix()} agy-login' first, or set GEMINI_API_KEY in .env.`,
      };
    }
    return { valid: true };
  }

  // Pi-auth: skip the API-key checks, but the host auth file must exist to mount.
  if (piAuthFlagEnabled()) {
    const authPath = resolveHostPiAuthPath();
    if (!fs.existsSync(authPath)) {
      return {
        valid: false,
        error: `${USE_PI_AUTH_ENV} is set but no pi credentials were found at ${authPath}. Authenticate with pi first.`,
      };
    }
    return { valid: true };
  }

  // 2. The selected provider must have a credential
  if (!hasCredential(spec.providerId)) {
    return { valid: false, error: describeMissingCredential(spec.providerId) };
  }

  // 3. Exactly one provider may be configured. Several complete credentials make
  //    the scan's provider depend on SHANNON_AI_MODEL alone, which is too easy to
  //    misread as "both are in play" and too easy to redirect by editing one line.
  const configured = configuredProviders();
  if (configured.length > 1) {
    const setKeys = (id: CuratedProviderId): string[] =>
      PROVIDER_API_KEY_ENV[id].filter((name) => Boolean(process.env[name]));
    const list = configured.map((id) => `${id} (${setKeys(id).join(', ')})`).join(' and ');
    const others = configured.filter((id) => id !== spec.providerId);
    const extraVars = others.flatMap(setKeys);

    const dropHint =
      getMode() === 'local'
        ? 'remove them from .env or unset them in your shell:'
        : "unset them in your shell, or reconfigure with 'npx @keygraph/shannon setup':";

    const lines = [`Credentials for more than one provider are set: ${list}.`];
    if (extraVars.length > 0) {
      lines.push(
        `Shannon runs one provider per scan, selected by SHANNON_AI_MODEL ("${spec.providerId}:...").`,
        `Keep ${spec.providerId} and drop the rest — ${dropHint}`,
        `  unset ${extraVars.join(' ')}`,
      );
    }
    return { valid: false, error: lines.join('\n') };
  }

  return { valid: true };
}
