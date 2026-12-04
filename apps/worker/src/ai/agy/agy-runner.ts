// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Low-level streaming subprocess driver for headless `agy` invocations.
 *
 * Uses `--input-format stream-json --output-format stream-json` so arbitrarily
 * large prompts travel over stdin (never hitting Linux MAX_ARG_STRLEN / E2BIG)
 * and tool/assistant/usage events stream back as NDJSON lines.
 */

import { execFile, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type { ToolDefinition } from '@earendil-works/pi-coding-agent';
import { type McpToolBridge, SHANNON_MCP_SERVER_NAME, startMcpToolBridge } from './mcp-bridge.js';
import { type AgyToolPolicyMode, buildAgyProcessEnv, getAgyBinaryPath, prepareAgySessionEnv } from './session-env.js';
import {
  type AgyResultPayload,
  type AgyUsage,
  isAgyAuthRequiredOutput,
  NdjsonLineParser,
  normalizeAgyToolName,
} from './stream-parser.js';

const execFileAsync = promisify(execFile);

export class AgyAuthError extends Error {
  override readonly name = 'AgyAuthError';
}

export class AgyModelNotFoundError extends Error {
  override readonly name = 'AgyModelNotFoundError';
}

export class AgyTerminationError extends Error {
  override readonly name = 'AgyTerminationError';

  constructor(
    readonly reason: 'cancellation' | 'timeout' | 'turn-limit',
    message: string,
    readonly usage: AgyUsage,
    readonly turns: number,
  ) {
    super(message);
  }
}

export interface AgySessionOptions {
  readonly cwd: string;
  readonly prompt: string;
  readonly modelId: string;
  readonly mode: AgyToolPolicyMode;
  readonly tools?: readonly ToolDefinition[] | undefined;
  readonly jsonSchema?: Record<string, unknown> | undefined;
  readonly effort?: string | undefined;
  readonly includePlaywrightSkill?: boolean | undefined;
  readonly avoidPatterns?: readonly string[] | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxTurns?: number | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly onAssistantText?: ((text: string, turnCount: number) => void) | undefined;
  readonly onToolStart?: ((toolCallId: string, toolName: string, args: unknown) => void) | undefined;
  readonly onToolEnd?: ((toolCallId: string, toolName: string, isError: boolean) => void) | undefined;
  readonly stopWhenTerminated?: (() => boolean) | undefined;
}

export interface AgySessionResult {
  readonly status: string;
  readonly response: string;
  readonly structuredOutput?: unknown;
  readonly error?: string | undefined;
  readonly turns: number;
  readonly usage: AgyUsage;
  readonly durationMs: number;
}

const ZERO_USAGE: AgyUsage = {
  input_tokens: 0,
  output_tokens: 0,
  thinking_tokens: 0,
  cache_read_tokens: 0,
  total_tokens: 0,
};

function mergeUsage(acc: AgyUsage, next: AgyUsage | undefined): AgyUsage {
  if (!next) return acc;
  return {
    input_tokens: Math.max(acc.input_tokens, next.input_tokens ?? 0),
    output_tokens: Math.max(acc.output_tokens, next.output_tokens ?? 0),
    thinking_tokens: Math.max(acc.thinking_tokens ?? 0, next.thinking_tokens ?? 0),
    cache_read_tokens: Math.max(acc.cache_read_tokens ?? 0, next.cache_read_tokens ?? 0),
    total_tokens: Math.max(acc.total_tokens ?? 0, next.total_tokens ?? 0),
  };
}

export async function checkAgyBinaryVersion(): Promise<string> {
  const bin = getAgyBinaryPath();
  const { stdout } = await execFileAsync(bin, ['--version'], { timeout: 10_000 });
  return stdout.trim();
}

function isModelNotFoundMessage(message: string): boolean {
  return /invalid model selection|is not recognized as a known model/iu.test(message);
}

export async function runAgySession(options: AgySessionOptions): Promise<AgySessionResult> {
  const startedAt = Date.now();
  const tools = options.tools ?? [];
  const localToolNames = new Set(tools.map((t) => t.name));

  let bridge: McpToolBridge | undefined;
  if (tools.length > 0 && options.mode !== 'no-tools') {
    bridge = await startMcpToolBridge({
      tools,
      signal: options.signal,
      onToolStart: (callId, toolName, args) => {
        options.onToolStart?.(callId, toolName, args);
      },
      onToolEnd: (callId, toolName, isError) => {
        options.onToolEnd?.(callId, toolName, isError);
      },
    });
  }

  const sessionEnv = await prepareAgySessionEnv({
    cwd: options.cwd,
    mode: options.mode,
    mcpBridge: bridge,
    includePlaywrightSkill: options.includePlaywrightSkill,
    avoidPatterns: options.avoidPatterns,
  });

  let schemaPath: string | undefined;
  if (options.jsonSchema) {
    schemaPath = path.join(os.tmpdir(), `shannon-agy-schema-${randomUUID()}.json`);
    fs.writeFileSync(schemaPath, JSON.stringify(options.jsonSchema), { mode: 0o600 });
  }

  const args: string[] = [
    '--input-format',
    'stream-json',
    '--output-format',
    'stream-json',
    '--disable-slash-commands',
    '--settings',
    sessionEnv.settingsPath,
  ];

  const trimmedModel = options.modelId.trim();
  if (trimmedModel && trimmedModel !== 'default') {
    args.push('--model', trimmedModel);
  }

  const effort = options.effort ?? process.env.SHANNON_AGY_EFFORT?.trim();
  if (effort) {
    args.push('--effort', effort);
  }

  if (schemaPath) {
    args.push('--json-schema', schemaPath);
  }

  if (sessionEnv.useDangerouslySkipPermissions) {
    args.push('--dangerously-skip-permissions');
  } else {
    args.push('--mode', 'auto');
  }

  const childEnv = buildAgyProcessEnv(sessionEnv.sessionHome, sessionEnv.authMode);
  const bin = getAgyBinaryPath();

  let terminationReason: 'cancellation' | 'timeout' | 'turn-limit' | undefined;
  let authFailedMessage: string | undefined;
  let resultPayload: AgyResultPayload | undefined;
  let lastUsage: AgyUsage = ZERO_USAGE;
  let turnCount = 0;
  let stderrBuffer = '';
  let lastAssistantText = '';
  const seenToolStarts = new Set<string>();
  const seenToolEnds = new Set<string>();

  try {
    await new Promise<void>((resolve, reject) => {
      const child = spawn(bin, args, {
        cwd: options.cwd,
        env: childEnv,
        stdio: ['pipe', 'pipe', 'pipe'],
      });

      let settled = false;
      let killTimer: NodeJS.Timeout | undefined;
      let timeoutTimer: NodeJS.Timeout | undefined;

      const terminateChild = (reason?: 'cancellation' | 'timeout' | 'turn-limit'): void => {
        if (reason && terminationReason === undefined) {
          terminationReason = reason;
        }
        try {
          child.kill('SIGTERM');
        } catch {
          // Process already exited.
        }
        if (!killTimer) {
          killTimer = setTimeout(() => {
            try {
              child.kill('SIGKILL');
            } catch {
              // Ignore.
            }
          }, 3_000);
          killTimer.unref?.();
        }
      };

      const onAbort = (): void => terminateChild('cancellation');

      const cleanupListeners = (): void => {
        if (timeoutTimer) clearTimeout(timeoutTimer);
        if (killTimer) clearTimeout(killTimer);
        options.signal?.removeEventListener('abort', onAbort);
      };

      if (options.signal?.aborted) {
        cleanupListeners();
        terminateChild('cancellation');
        settled = true;
        reject(new AgyTerminationError('cancellation', 'Session cancelled before start.', lastUsage, turnCount));
        return;
      }

      options.signal?.addEventListener('abort', onAbort, { once: true });

      if (options.timeoutMs !== undefined && options.timeoutMs > 0) {
        timeoutTimer = setTimeout(() => terminateChild('timeout'), options.timeoutMs);
      }

      const parser = new NdjsonLineParser();

      const handleEvent = (ev: ReturnType<NdjsonLineParser['push']>[number]): void => {
        if (ev.event === 'step_update') {
          const step = ev.step_update;
          if (step.usage) {
            lastUsage = mergeUsage(lastUsage, step.usage);
          }

          if (step.step_type === 'agent_response' && step.state === 'DONE') {
            turnCount += 1;
            const text = step.text_delta ?? '';
            if (text.trim()) {
              lastAssistantText = text;
              options.onAssistantText?.(text, turnCount);
            }
            if (options.maxTurns !== undefined && turnCount >= options.maxTurns && !options.stopWhenTerminated?.()) {
              terminateChild('turn-limit');
            }
            return;
          }

          if (step.step_type === 'tool') {
            const rawToolName = step.tool_info?.name ?? step.tool_name ?? 'tool';
            const normalizedName = normalizeAgyToolName(rawToolName, localToolNames);
            // MCP tools already emit start/end via mcp-bridge with exact args; avoid duplicate trace rows.
            const isMcpLocalTool =
              localToolNames.has(normalizedName) &&
              (rawToolName.includes(SHANNON_MCP_SERVER_NAME) || localToolNames.has(rawToolName));
            const stepKey = `${step.step_index ?? 'x'}:${rawToolName}`;

            if (!isMcpLocalTool) {
              if (step.state === 'ACTIVE' && !seenToolStarts.has(stepKey)) {
                seenToolStarts.add(stepKey);
                options.onToolStart?.(`agy-${stepKey}`, normalizedName, step.tool_info?.parameters ?? {});
              } else if (step.state === 'DONE') {
                if (!seenToolStarts.has(stepKey)) {
                  seenToolStarts.add(stepKey);
                  options.onToolStart?.(`agy-${stepKey}`, normalizedName, step.tool_info?.parameters ?? {});
                }
                if (!seenToolEnds.has(stepKey)) {
                  seenToolEnds.add(stepKey);
                  options.onToolEnd?.(`agy-${stepKey}`, normalizedName, step.tool_info?.error !== undefined);
                }
              }
            }
          }
          return;
        }

        if (ev.event === 'result') {
          resultPayload = ev.result;
          if (ev.result.usage) {
            lastUsage = mergeUsage(lastUsage, ev.result.usage);
          }
          if (ev.result.num_turns !== undefined && ev.result.num_turns > turnCount) {
            turnCount = ev.result.num_turns;
          }
        }
      };

      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (chunk: string) => {
        for (const ev of parser.push(chunk)) {
          handleEvent(ev);
        }
      });

      child.stderr.setEncoding('utf8');
      child.stderr.on('data', (chunk: string) => {
        if (stderrBuffer.length < 16_384) {
          stderrBuffer += chunk;
        }
        if (!authFailedMessage && isAgyAuthRequiredOutput(stderrBuffer)) {
          authFailedMessage =
            'Antigravity CLI (agy) is not authenticated inside the worker container. ' +
            "Run './shannon agy-login' (or configure GEMINI_API_KEY / ADC) and retry.";
          terminateChild();
        }
      });

      child.on('error', (err) => {
        if (settled) return;
        settled = true;
        cleanupListeners();
        reject(err);
      });

      child.on('close', (code) => {
        if (settled) return;
        settled = true;
        cleanupListeners();

        for (const ev of parser.flush()) {
          handleEvent(ev);
        }

        if (authFailedMessage) {
          reject(new AgyAuthError(authFailedMessage));
          return;
        }

        if (terminationReason) {
          reject(
            new AgyTerminationError(
              terminationReason,
              `agy session terminated (${terminationReason}).`,
              lastUsage,
              turnCount,
            ),
          );
          return;
        }

        if (resultPayload) {
          if (resultPayload.status === 'ERROR' && resultPayload.error && isModelNotFoundMessage(resultPayload.error)) {
            reject(new AgyModelNotFoundError(resultPayload.error));
            return;
          }
          resolve();
          return;
        }

        if (code !== 0) {
          const detail = stderrBuffer.trim().slice(0, 800) || `exit code ${code ?? 'unknown'}`;
          if (isModelNotFoundMessage(detail)) {
            reject(new AgyModelNotFoundError(detail));
            return;
          }
          reject(new Error(`agy exited with status ${code ?? 'unknown'}: ${detail}`));
          return;
        }

        resolve();
      });

      child.stdin.on('error', () => undefined);
      const userTurn = JSON.stringify({ event: 'user', message: { content: options.prompt } });
      child.stdin.write(`${userTurn}\n`, 'utf8', () => {
        child.stdin.end();
      });
    });
  } finally {
    if (schemaPath) {
      await fs.promises.rm(schemaPath, { force: true }).catch(() => undefined);
    }
    await sessionEnv.cleanup();
    await bridge?.close();
  }

  const durationMs = Date.now() - startedAt;
  const finalStatus = resultPayload?.status ?? 'SUCCESS';
  const finalResponse = resultPayload?.response ?? lastAssistantText;

  return {
    status: finalStatus,
    response: finalResponse,
    ...(resultPayload?.structured_output !== undefined && { structuredOutput: resultPayload.structured_output }),
    ...(resultPayload?.error !== undefined && { error: resultPayload.error }),
    turns: turnCount || resultPayload?.num_turns || 1,
    usage: lastUsage,
    durationMs,
  };
}
