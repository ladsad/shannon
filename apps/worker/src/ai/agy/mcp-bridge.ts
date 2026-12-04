// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Ephemeral per-session Streamable HTTP MCP server exposing Shannon's stateful
 * in-process TypeScript tools (`callerTools`, `submit_result`, and confined
 * repository tools) to headless `agy` subprocesses.
 *
 * Binds exclusively to 127.0.0.1 on an ephemeral port and enforces a random
 * per-session Bearer token with constant-time comparison.
 */

import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import http from 'node:http';
import type { AgentToolResult, ToolDefinition } from '@earendil-works/pi-coding-agent';
import { Value } from 'typebox/value';

export const SHANNON_MCP_SERVER_NAME = 'shannon-tools';
const MAX_REQUEST_BODY_BYTES = 16 * 1024 * 1024;
const SUPPORTED_PROTOCOL_VERSION = '2025-03-26';

export interface McpToolBridgeOptions {
  readonly tools: readonly ToolDefinition[];
  readonly signal?: AbortSignal | undefined;
  readonly onToolStart?: ((toolCallId: string, toolName: string, args: unknown) => void) | undefined;
  readonly onToolEnd?: ((toolCallId: string, toolName: string, isError: boolean) => void) | undefined;
}

export interface McpToolBridge {
  readonly url: string;
  readonly token: string;
  readonly toolNames: readonly string[];
  hasTerminated(): boolean;
  close(): Promise<void>;
}

interface JsonRpcRequest {
  readonly jsonrpc?: unknown;
  readonly id?: string | number | null;
  readonly method?: unknown;
  readonly params?: unknown;
}

type RawToolExecutor = (
  toolCallId: string,
  params: unknown,
  signal: AbortSignal | undefined,
  onUpdate: undefined,
  ctx: Record<string, never>,
) => Promise<AgentToolResult<unknown> & { terminate?: boolean }>;

function sanitizeJsonSchema(schema: unknown): Record<string, unknown> {
  try {
    const cloned = JSON.parse(JSON.stringify(schema)) as unknown;
    if (typeof cloned === 'object' && cloned !== null && !Array.isArray(cloned)) {
      return cloned as Record<string, unknown>;
    }
  } catch {
    // Fall through to permissive object schema if serialization fails.
  }
  return { type: 'object', additionalProperties: true };
}

function tokensEqual(expected: string, actual: string): boolean {
  const expectedBuf = Buffer.from(expected, 'utf8');
  const actualBuf = Buffer.from(actual, 'utf8');
  if (expectedBuf.byteLength !== actualBuf.byteLength) return false;
  return timingSafeEqual(expectedBuf, actualBuf);
}

function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
  });
  res.end(body);
}

function jsonRpcError(id: string | number | null, code: number, message: string) {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

function readRequestBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;

    req.on('data', (chunk: Buffer) => {
      totalBytes += chunk.byteLength;
      if (totalBytes > MAX_REQUEST_BODY_BYTES) {
        req.destroy();
        reject(new Error('Request body exceeded maximum allowed size.'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', (err) => reject(err));
  });
}

function formatValidationErrors(schema: ToolDefinition['parameters'], value: unknown): string {
  const errors: string[] = [];
  for (const err of Value.Errors(schema, value)) {
    const pathLabel = err.instancePath || '/';
    errors.push(`${pathLabel}: ${err.message}`);
    if (errors.length >= 6) break;
  }
  return errors.length > 0 ? errors.join('; ') : 'Arguments did not match tool schema.';
}

function extractTextContent(result: AgentToolResult<unknown>): Array<{ type: 'text'; text: string }> {
  const blocks: Array<{ type: 'text'; text: string }> = [];
  for (const block of result.content) {
    if (block.type === 'text') {
      blocks.push({ type: 'text', text: block.text });
    }
  }
  if (blocks.length === 0) {
    blocks.push({ type: 'text', text: 'OK' });
  }
  return blocks;
}

export async function startMcpToolBridge(options: McpToolBridgeOptions): Promise<McpToolBridge> {
  const token = randomBytes(32).toString('hex');
  const expectedAuth = `Bearer ${token}`;
  const toolMap = new Map<string, ToolDefinition>();
  const toolList: Array<{ name: string; description: string; inputSchema: Record<string, unknown> }> = [];

  for (const tool of options.tools) {
    if (toolMap.has(tool.name)) {
      throw new Error(`Duplicate MCP tool registration: ${tool.name}`);
    }
    toolMap.set(tool.name, tool);
    toolList.push({
      name: tool.name,
      description: tool.description,
      inputSchema: sanitizeJsonSchema(tool.parameters),
    });
  }

  let terminated = false;

  async function handleToolCall(params: unknown): Promise<unknown> {
    if (typeof params !== 'object' || params === null) {
      throw Object.assign(new Error('Invalid tools/call params.'), { jsonRpcCode: -32602 });
    }
    const callParams = params as { name?: unknown; arguments?: unknown };
    if (typeof callParams.name !== 'string' || !callParams.name) {
      throw Object.assign(new Error('Tool name must be a non-empty string.'), { jsonRpcCode: -32602 });
    }

    const tool = toolMap.get(callParams.name);
    if (!tool) {
      throw Object.assign(new Error(`Unknown tool: ${callParams.name}`), { jsonRpcCode: -32602 });
    }

    const callId = `mcp-${randomUUID()}`;
    const rawArgs = callParams.arguments ?? {};
    let preparedArgs: unknown = rawArgs;
    try {
      if (tool.prepareArguments) {
        preparedArgs = tool.prepareArguments(rawArgs);
      }
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      return {
        content: [{ type: 'text', text: `Invalid arguments for ${tool.name}: ${detail}` }],
        isError: true,
      };
    }

    if (!Value.Check(tool.parameters, preparedArgs)) {
      const summary = formatValidationErrors(tool.parameters, preparedArgs);
      options.onToolStart?.(callId, tool.name, preparedArgs);
      options.onToolEnd?.(callId, tool.name, true);
      return {
        content: [{ type: 'text', text: `Schema validation failed for ${tool.name}: ${summary}` }],
        isError: true,
      };
    }

    options.onToolStart?.(callId, tool.name, preparedArgs);
    try {
      const execute = tool.execute as unknown as RawToolExecutor;
      const result = await execute(callId, preparedArgs, options.signal, undefined, {});
      if (result.terminate === true) {
        terminated = true;
      }
      options.onToolEnd?.(callId, tool.name, false);
      return {
        content: extractTextContent(result),
        isError: false,
      };
    } catch (err) {
      options.onToolEnd?.(callId, tool.name, true);
      const detail = err instanceof Error ? err.message : String(err);
      return {
        content: [{ type: 'text', text: detail }],
        isError: true,
      };
    }
  }

  async function dispatchRpc(req: JsonRpcRequest): Promise<{ status: number; body?: unknown }> {
    const id = req.id === undefined ? null : req.id;
    const isNotification = req.id === undefined;

    if (req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
      return { status: 400, body: jsonRpcError(id, -32600, 'Invalid JSON-RPC 2.0 request.') };
    }

    if (req.method === 'notifications/initialized' || req.method === 'notifications/cancelled') {
      return { status: 202 };
    }

    if (isNotification) {
      return { status: 202 };
    }

    switch (req.method) {
      case 'initialize': {
        const initParams =
          typeof req.params === 'object' && req.params !== null ? (req.params as { protocolVersion?: unknown }) : {};
        const protocolVersion =
          typeof initParams.protocolVersion === 'string' && initParams.protocolVersion.trim()
            ? initParams.protocolVersion
            : SUPPORTED_PROTOCOL_VERSION;
        return {
          status: 200,
          body: {
            jsonrpc: '2.0',
            id,
            result: {
              protocolVersion,
              capabilities: { tools: {} },
              serverInfo: { name: SHANNON_MCP_SERVER_NAME, version: '1.0.0' },
            },
          },
        };
      }
      case 'ping':
        return { status: 200, body: { jsonrpc: '2.0', id, result: {} } };
      case 'tools/list':
        return { status: 200, body: { jsonrpc: '2.0', id, result: { tools: toolList } } };
      case 'tools/call':
        try {
          const result = await handleToolCall(req.params);
          return { status: 200, body: { jsonrpc: '2.0', id, result } };
        } catch (err) {
          const code =
            typeof err === 'object' && err !== null && 'jsonRpcCode' in err && typeof err.jsonRpcCode === 'number'
              ? err.jsonRpcCode
              : -32603;
          const message = err instanceof Error ? err.message : 'Internal tool error.';
          return { status: 200, body: jsonRpcError(id, code, message) };
        }
      default:
        return { status: 200, body: jsonRpcError(id, -32601, `Method not found: ${req.method}`) };
    }
  }

  const server = http.createServer(async (req, res) => {
    const requestUrl = req.url ?? '/';
    if (!requestUrl.startsWith('/mcp')) {
      sendJson(res, 404, { error: 'Not found' });
      return;
    }

    const authHeader = req.headers.authorization;
    if (typeof authHeader !== 'string' || !tokensEqual(expectedAuth, authHeader)) {
      sendJson(res, 401, { error: 'Unauthorized' });
      return;
    }

    if (req.method === 'DELETE') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'Method not allowed' });
      return;
    }

    let rawBody: string;
    try {
      rawBody = await readRequestBody(req);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to read request body.';
      sendJson(res, 400, jsonRpcError(null, -32700, message));
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      sendJson(res, 400, jsonRpcError(null, -32700, 'Parse error'));
      return;
    }

    if (Array.isArray(parsed)) {
      const responses: unknown[] = [];
      for (const item of parsed) {
        if (typeof item === 'object' && item !== null) {
          const outcome = await dispatchRpc(item as JsonRpcRequest);
          if (outcome.body !== undefined) responses.push(outcome.body);
        }
      }
      if (responses.length === 0) {
        res.writeHead(202);
        res.end();
        return;
      }
      sendJson(res, 200, responses);
      return;
    }

    if (typeof parsed !== 'object' || parsed === null) {
      sendJson(res, 400, jsonRpcError(null, -32600, 'Invalid JSON-RPC payload.'));
      return;
    }

    const outcome = await dispatchRpc(parsed as JsonRpcRequest);
    if (outcome.body === undefined) {
      res.writeHead(outcome.status);
      res.end();
      return;
    }
    sendJson(res, outcome.status, outcome.body);
  });

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error): void => reject(err);
    server.once('error', onError);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', onError);
      resolve();
    });
  });

  const address = server.address();
  if (!address || typeof address === 'string') {
    server.close();
    throw new Error('Failed to bind MCP tool bridge to an ephemeral loopback port.');
  }

  return {
    url: `http://127.0.0.1:${address.port}/mcp`,
    token,
    toolNames: Object.freeze(toolList.map((t) => t.name)),
    hasTerminated: () => terminated,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}
