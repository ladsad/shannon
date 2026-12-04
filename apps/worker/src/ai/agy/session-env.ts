// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Per-session isolated HOME, settings, MCP config, and auth linkage for parallel
 * headless `agy` runs inside the worker container.
 */

import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { getAgentDir } from '@earendil-works/pi-coding-agent';
import { permissionSystemConfigPath } from '../pi/permission-system.js';
import { type McpToolBridge, SHANNON_MCP_SERVER_NAME } from './mcp-bridge.js';

export const AGY_AUTH_CONTAINER_DIR = '/tmp/.agy-auth';
export const AGY_SESSIONS_ROOT = '/tmp/.agy-sessions';
export const AGY_ADC_CONTAINER_PATH = '/tmp/.config/gcloud/application_default_credentials.json';
const PLAYWRIGHT_SKILL_SRC = '/tmp/.claude/skills/playwright-cli';

export type AgyAuthMode = 'oauth' | 'gemini-api-key' | 'adc';
export type AgyToolPolicyMode = 'full' | 'confined-mcp-only' | 'no-tools';

export interface AgySessionEnvOptions {
  readonly cwd: string;
  readonly mode: AgyToolPolicyMode;
  readonly mcpBridge?: McpToolBridge | undefined;
  readonly includePlaywrightSkill?: boolean | undefined;
  readonly authDir?: string | undefined;
  readonly sessionsRoot?: string | undefined;
  readonly avoidPatterns?: readonly string[] | undefined;
}

export interface AgySessionEnv {
  readonly sessionHome: string;
  readonly settingsPath: string;
  readonly useDangerouslySkipPermissions: boolean;
  readonly authMode: AgyAuthMode;
  cleanup(): Promise<void>;
}

const EPHEMERAL_GEMINI_DIRS = new Set([
  'annotations',
  'brain',
  'browser_recordings',
  'cache',
  'chapter_titles',
  'conversations',
  'crashes',
  'daemon',
  'html_artifacts',
  'implicit',
  'knowledge',
  'logs',
  'persistent_terminals',
  'plugin_data',
  'presence',
  'scratch',
  'sidecar_data',
]);

const SKIPPED_SHARED_CONFIG_FILES = new Set(['mcp_config.json', 'settings.json']);

export function resolveAgyAuthMode(): AgyAuthMode {
  const explicit = process.env.SHANNON_AGY_AUTH_MODE?.trim().toLowerCase();
  if (explicit === 'gemini-api-key' || explicit === 'adc' || explicit === 'oauth') {
    return explicit;
  }
  if (process.env.GEMINI_API_KEY?.trim()) return 'gemini-api-key';
  if (process.env.AGY_ADC_AUTH?.trim().toLowerCase() === 'true') return 'adc';
  return 'oauth';
}

export function resolveAgyAuthDir(override?: string): string {
  return override ?? (process.env.SHANNON_AGY_AUTH_CONTAINER_DIR?.trim() || AGY_AUTH_CONTAINER_DIR);
}

export function agyAuthPresent(overrideDir?: string): boolean {
  const mode = resolveAgyAuthMode();
  if (mode === 'gemini-api-key') {
    return Boolean(process.env.GEMINI_API_KEY?.trim());
  }
  if (mode === 'adc') {
    const adcPath = process.env.GOOGLE_APPLICATION_CREDENTIALS?.trim() || AGY_ADC_CONTAINER_PATH;
    return fs.existsSync(adcPath);
  }
  const authDir = resolveAgyAuthDir(overrideDir);
  if (!fs.existsSync(authDir)) return false;
  const geminiDir = path.join(authDir, '.gemini');
  if (fs.existsSync(geminiDir)) {
    try {
      return fs.readdirSync(geminiDir).length > 0;
    } catch {
      return false;
    }
  }
  try {
    return fs.readdirSync(authDir).length > 0;
  } catch {
    return false;
  }
}

/**
 * Read code_path avoid patterns synced by ConfigLoaderService into pi-permission-system's
 * config file so agy enforces the same deny policy without relying on pi extensions.
 */
export function readCodePathAvoidPatterns(agentDir: string = getAgentDir()): string[] {
  const configPath = permissionSystemConfigPath(agentDir);
  if (!fs.existsSync(configPath)) return [];
  try {
    const raw = JSON.parse(fs.readFileSync(configPath, 'utf8')) as {
      permission?: { path?: Record<string, unknown> };
    };
    const pathRules = raw.permission?.path;
    if (!pathRules || typeof pathRules !== 'object') return [];
    const denied: string[] = [];
    for (const [pattern, decision] of Object.entries(pathRules)) {
      if (decision === 'deny' && pattern) {
        denied.push(pattern);
      }
    }
    return denied;
  } catch {
    return [];
  }
}

function toAgyDenyRules(patterns: readonly string[]): string[] {
  const rules = new Set<string>();
  for (const raw of patterns) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    rules.add(`read_file(${trimmed})`);
    rules.add(`write_file(${trimmed})`);
  }
  return [...rules];
}

function symlinkIfMissing(target: string, linkPath: string): void {
  if (fs.existsSync(linkPath)) return;
  try {
    fs.symlinkSync(target, linkPath);
  } catch {
    // Best-effort linkage if target vanished or filesystem disallows symlinks.
  }
}

function linkDirectoryEntries(
  srcDir: string,
  destDir: string,
  skipNames: ReadonlySet<string>,
  mergeSubdirs: ReadonlySet<string>,
): void {
  if (!fs.existsSync(srcDir)) return;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(srcDir, { withFileTypes: true });
  } catch {
    return;
  }
  fs.mkdirSync(destDir, { recursive: true });
  for (const entry of entries) {
    if (skipNames.has(entry.name)) continue;
    const srcPath = path.join(srcDir, entry.name);
    const destPath = path.join(destDir, entry.name);
    if (mergeSubdirs.has(entry.name) && entry.isDirectory()) {
      linkDirectoryEntries(srcPath, destPath, SKIPPED_SHARED_CONFIG_FILES, new Set());
      continue;
    }
    symlinkIfMissing(srcPath, destPath);
  }
}

function linkAuthStateIntoSessionHome(authDir: string, sessionHome: string, authMode: AgyAuthMode): void {
  if (authMode === 'adc') {
    const adcFile = process.env.GOOGLE_APPLICATION_CREDENTIALS?.trim() || AGY_ADC_CONTAINER_PATH;
    if (fs.existsSync(adcFile)) {
      const gcloudDir = path.join(sessionHome, '.config', 'gcloud');
      fs.mkdirSync(gcloudDir, { recursive: true });
      symlinkIfMissing(adcFile, path.join(gcloudDir, 'application_default_credentials.json'));
    }
    return;
  }

  if (authMode !== 'oauth' || !fs.existsSync(authDir)) return;

  // Link top-level hidden state (.local, .config) excluding .gemini (handled selectively below).
  for (const topEntry of ['.local', '.config']) {
    const src = path.join(authDir, topEntry);
    if (fs.existsSync(src)) {
      symlinkIfMissing(src, path.join(sessionHome, topEntry));
    }
  }

  const authGeminiDir = path.join(authDir, '.gemini');
  const sessionGeminiDir = path.join(sessionHome, '.gemini');
  if (fs.existsSync(authGeminiDir)) {
    linkDirectoryEntries(
      authGeminiDir,
      sessionGeminiDir,
      EPHEMERAL_GEMINI_DIRS,
      new Set(['config', 'antigravity-cli']),
    );
  }
}

export function buildAgySettings(options: {
  readonly cwd: string;
  readonly mode: AgyToolPolicyMode;
  readonly authMode: AgyAuthMode;
  readonly avoidPatterns?: readonly string[] | undefined;
}): { settings: Record<string, unknown>; useDangerouslySkipPermissions: boolean } {
  const baseSettings: Record<string, unknown> = {
    trustedWorkspaces: [options.cwd],
    disableSlashCommands: true,
    enableTerminalSandbox: false,
    allowNonWorkspaceAccess: options.mode === 'full',
  };

  if (options.authMode === 'gemini-api-key') {
    baseSettings.modelProvider = 'gemini';
  }

  if (options.mode === 'no-tools') {
    return {
      useDangerouslySkipPermissions: false,
      settings: {
        ...baseSettings,
        permissions: {
          allow: [],
          deny: [
            'command(*)',
            'write_file(*)',
            'read_file(*)',
            'read_url(*)',
            'execute_url(*)',
            'download_url(*)',
            'mcp(*)',
          ],
        },
      },
    };
  }

  if (options.mode === 'confined-mcp-only') {
    return {
      useDangerouslySkipPermissions: false,
      settings: {
        ...baseSettings,
        permissions: {
          allow: [`mcp(${SHANNON_MCP_SERVER_NAME}/*)`],
          deny: ['command(*)', 'write_file(*)', 'read_file(*)', 'read_url(*)', 'execute_url(*)', 'download_url(*)'],
        },
      },
    };
  }

  const avoidRules = options.avoidPatterns ? toAgyDenyRules(options.avoidPatterns) : [];
  if (avoidRules.length > 0) {
    return {
      useDangerouslySkipPermissions: false,
      settings: {
        ...baseSettings,
        permissions: {
          allow: [
            'command(*)',
            'read_file(*)',
            'write_file(*)',
            'read_url(*)',
            'execute_url(*)',
            'download_url(*)',
            `mcp(${SHANNON_MCP_SERVER_NAME}/*)`,
          ],
          deny: avoidRules,
        },
      },
    };
  }

  return {
    useDangerouslySkipPermissions: true,
    settings: baseSettings,
  };
}

export async function prepareAgySessionEnv(options: AgySessionEnvOptions): Promise<AgySessionEnv> {
  const authMode = resolveAgyAuthMode();
  const authDir = resolveAgyAuthDir(options.authDir);
  const sessionsRoot = options.sessionsRoot ?? (process.env.SHANNON_AGY_SESSIONS_ROOT?.trim() || AGY_SESSIONS_ROOT);
  fs.mkdirSync(sessionsRoot, { recursive: true });

  const sessionHome = path.join(sessionsRoot, `session-${randomUUID()}`);
  const geminiConfigDir = path.join(sessionHome, '.gemini', 'config');
  const cliConfigDir = path.join(sessionHome, '.gemini', 'antigravity-cli');
  fs.mkdirSync(geminiConfigDir, { recursive: true });
  fs.mkdirSync(cliConfigDir, { recursive: true });

  linkAuthStateIntoSessionHome(authDir, sessionHome, authMode);

  const { settings, useDangerouslySkipPermissions } = buildAgySettings({
    cwd: options.cwd,
    mode: options.mode,
    authMode,
    avoidPatterns: options.avoidPatterns,
  });

  const settingsPath = path.join(sessionHome, 'session-settings.json');
  fs.writeFileSync(settingsPath, `${JSON.stringify(settings, null, 2)}\n`, { mode: 0o600 });
  // Also mirror into ~/.gemini/antigravity-cli/settings.json for settings keys like modelProvider.
  fs.writeFileSync(path.join(cliConfigDir, 'settings.json'), `${JSON.stringify(settings, null, 2)}\n`, {
    mode: 0o600,
  });

  if (options.mcpBridge) {
    const toolsConfig: Record<string, { eager: boolean }> = {};
    for (const toolName of options.mcpBridge.toolNames) {
      toolsConfig[toolName] = { eager: true };
    }
    const mcpConfig = {
      mcpServers: {
        [SHANNON_MCP_SERVER_NAME]: {
          serverUrl: options.mcpBridge.url,
          headers: { Authorization: `Bearer ${options.mcpBridge.token}` },
          timeoutSeconds: 600,
          tools: toolsConfig,
        },
      },
    };
    fs.writeFileSync(path.join(geminiConfigDir, 'mcp_config.json'), `${JSON.stringify(mcpConfig, null, 2)}\n`, {
      mode: 0o600,
    });
  }

  if (options.includePlaywrightSkill) {
    const skillSrc = process.env.PLAYWRIGHT_CLI_SKILL_PATH
      ? path.dirname(process.env.PLAYWRIGHT_CLI_SKILL_PATH)
      : PLAYWRIGHT_SKILL_SRC;
    if (fs.existsSync(skillSrc)) {
      const skillsDir = path.join(geminiConfigDir, 'skills');
      fs.mkdirSync(skillsDir, { recursive: true });
      symlinkIfMissing(skillSrc, path.join(skillsDir, 'playwright-cli'));
    }
  }

  return {
    sessionHome,
    settingsPath,
    useDangerouslySkipPermissions,
    authMode,
    cleanup: async () => {
      await fs.promises.rm(sessionHome, { recursive: true, force: true }).catch(() => undefined);
    },
  };
}

/** Resolve host environment passed to spawned `agy` subprocesses. */
export function buildAgyProcessEnv(sessionHome: string, authMode: AgyAuthMode): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: sessionHome,
    XDG_CONFIG_HOME: path.join(sessionHome, '.config'),
    XDG_CACHE_HOME: path.join(sessionHome, '.cache'),
  };
  if (authMode === 'adc') {
    env.AGY_ADC_AUTH = 'true';
    if (!env.GOOGLE_APPLICATION_CREDENTIALS) {
      env.GOOGLE_APPLICATION_CREDENTIALS = AGY_ADC_CONTAINER_PATH;
    }
  }
  return env;
}

/** Verify the `agy` binary exists and is executable; returns its version string. */
export function getAgyBinaryPath(): string {
  return process.env.SHANNON_AGY_BIN?.trim() || 'agy';
}

export function getAgyDefaultTempDir(): string {
  return os.tmpdir();
}
