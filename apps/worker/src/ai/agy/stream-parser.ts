// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Streaming NDJSON parser and diagnostics classifier for `agy --output-format stream-json`.
 */

import { SHANNON_MCP_SERVER_NAME } from './mcp-bridge.js';

export interface AgyUsage {
  readonly input_tokens: number;
  readonly output_tokens: number;
  readonly thinking_tokens?: number;
  readonly cache_read_tokens?: number;
  readonly total_tokens?: number;
}

export interface AgyInitPayload {
  readonly cwd?: string;
  readonly tools?: readonly string[];
  readonly permission_mode?: string;
  readonly model?: string;
  readonly agent?: string;
  readonly json_schema?: unknown;
}

export interface AgyToolInfo {
  readonly name?: string;
  readonly parameters?: Record<string, unknown>;
  readonly output?: string;
  readonly error?: { readonly type?: string; readonly message?: string };
}

export interface AgyStepUpdatePayload {
  readonly conversation_id?: string;
  readonly step_index?: number;
  readonly state?: string;
  readonly step_type?: string;
  readonly tool_name?: string;
  readonly text_delta?: string;
  readonly duration_seconds?: number;
  readonly usage?: AgyUsage;
  readonly tool_info?: AgyToolInfo;
  readonly subagent_info?: unknown;
}

export interface AgyResultPayload {
  readonly conversation_id?: string;
  readonly status: string;
  readonly response?: string;
  readonly error?: string;
  readonly duration_seconds?: number;
  readonly num_turns?: number;
  readonly structured_output?: unknown;
  readonly json_schema?: unknown;
  readonly usage?: AgyUsage;
}

export type AgyStreamEvent =
  | { readonly event: 'init'; readonly conversation_id?: string; readonly init: AgyInitPayload }
  | { readonly event: 'step_update'; readonly step_update: AgyStepUpdatePayload }
  | { readonly event: 'result'; readonly result: AgyResultPayload }
  | { readonly event: 'unknown'; readonly rawEvent: string; readonly raw: Record<string, unknown> };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function parseAgyStreamLine(line: string): AgyStreamEvent | null {
  const trimmed = line.trim();
  if (!trimmed) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!isRecord(parsed) || typeof parsed.event !== 'string') return null;

  if (parsed.event === 'init' && isRecord(parsed.init)) {
    return {
      event: 'init',
      ...(typeof parsed.conversation_id === 'string' && { conversation_id: parsed.conversation_id }),
      init: parsed.init as AgyInitPayload,
    };
  }
  if (parsed.event === 'step_update' && isRecord(parsed.step_update)) {
    return {
      event: 'step_update',
      step_update: parsed.step_update as AgyStepUpdatePayload,
    };
  }
  if (parsed.event === 'result' && isRecord(parsed.result) && typeof parsed.result.status === 'string') {
    return {
      event: 'result',
      result: parsed.result as unknown as AgyResultPayload,
    };
  }
  return { event: 'unknown', rawEvent: parsed.event, raw: parsed };
}

/** Stateful line-buffered NDJSON parser tolerant of arbitrary chunk splits. */
export class NdjsonLineParser {
  private buffer = '';

  push(chunk: string): AgyStreamEvent[] {
    this.buffer += chunk;
    const events: AgyStreamEvent[] = [];
    let newlineIndex = this.buffer.indexOf('\n');
    while (newlineIndex !== -1) {
      const line = this.buffer.slice(0, newlineIndex);
      this.buffer = this.buffer.slice(newlineIndex + 1);
      const event = parseAgyStreamLine(line);
      if (event) events.push(event);
      newlineIndex = this.buffer.indexOf('\n');
    }
    return events;
  }

  flush(): AgyStreamEvent[] {
    if (!this.buffer.trim()) {
      this.buffer = '';
      return [];
    }
    const event = parseAgyStreamLine(this.buffer);
    this.buffer = '';
    return event ? [event] : [];
  }
}

/** Detect unauthenticated agy prompts or missing API key errors that would otherwise block 60s. */
export function isAgyAuthRequiredOutput(stderrText: string): boolean {
  return (
    /authentication required/iu.test(stderrText) ||
    /please visit the url to log in/iu.test(stderrText) ||
    /paste the authorization code/iu.test(stderrText) ||
    /GEMINI_API_KEY is not set/iu.test(stderrText)
  );
}

/**
 * Normalize MCP-prefixed tool names (e.g. `mcp__shannon-tools__submit_result`,
 * `shannon-tools/submit_result`) back to Shannon's canonical local tool names
 * and map built-in agy tools to Shannon formatter labels.
 */
export function normalizeAgyToolName(rawName: string, localToolNames: ReadonlySet<string>): string {
  const prefixes = [
    `mcp__${SHANNON_MCP_SERVER_NAME}__`,
    `mcp_${SHANNON_MCP_SERVER_NAME}_`,
    `${SHANNON_MCP_SERVER_NAME}/`,
    `${SHANNON_MCP_SERVER_NAME}:`,
  ];
  for (const prefix of prefixes) {
    if (rawName.startsWith(prefix)) {
      const candidate = rawName.slice(prefix.length);
      if (localToolNames.has(candidate)) return candidate;
      return candidate;
    }
  }
  if (rawName === 'run_command') return 'bash';
  if (rawName === 'write_to_file' || rawName === 'write_file') return 'write';
  if (rawName === 'replace_file_content' || rawName === 'multi_replace_file_content') return 'edit';
  if (rawName === 'view_file' || rawName === 'read_file') return 'read';
  if (rawName === 'grep_search') return 'grep';
  if (rawName === 'find_by_name') return 'find';
  if (rawName === 'list_dir') return 'ls';
  return rawName;
}
