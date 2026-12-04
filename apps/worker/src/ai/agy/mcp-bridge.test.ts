// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { defineTool } from '@earendil-works/pi-coding-agent';
import { Type } from 'typebox';
import { startMcpToolBridge } from './mcp-bridge.js';

async function rpcPost(
  url: string,
  token: string | undefined,
  body: unknown,
): Promise<{ status: number; json: unknown }> {
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (token !== undefined) headers.authorization = `Bearer ${token}`;
  const res = await fetch(url, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, json: text ? JSON.parse(text) : undefined };
}

test('mcp-bridge enforces bearer authentication', async () => {
  const bridge = await startMcpToolBridge({ tools: [] });
  try {
    const missing = await rpcPost(bridge.url, undefined, { jsonrpc: '2.0', id: 1, method: 'ping' });
    assert.equal(missing.status, 401);

    const wrong = await rpcPost(bridge.url, 'wrong-token', { jsonrpc: '2.0', id: 1, method: 'ping' });
    assert.equal(wrong.status, 401);
  } finally {
    await bridge.close();
  }
});

test('mcp-bridge handles initialize, tools/list, tools/call, validation, and terminate', async () => {
  let recordedValue = '';
  const calls: string[] = [];

  const collector = defineTool({
    name: 'record_item',
    label: 'Record Item',
    description: 'Record a string value',
    parameters: Type.Object({ value: Type.String({ minLength: 2 }) }),
    async execute(_id, params) {
      recordedValue = params.value;
      return { content: [{ type: 'text', text: `Recorded ${params.value}` }], details: undefined };
    },
  });

  const submit = defineTool({
    name: 'submit_result',
    label: 'Submit Result',
    description: 'Submit final result',
    parameters: Type.Object({ ok: Type.Boolean() }),
    async execute(_id, params) {
      return {
        content: [{ type: 'text', text: `ok=${params.ok}` }],
        details: undefined,
        terminate: true,
      };
    },
  });

  const bridge = await startMcpToolBridge({
    tools: [collector, submit],
    onToolStart: (_id, name) => calls.push(`start:${name}`),
    onToolEnd: (_id, name, isError) => calls.push(`end:${name}:${isError}`),
  });

  try {
    const init = await rpcPost(bridge.url, bridge.token, {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-03-26' },
    });
    assert.equal(init.status, 200);
    const initResult = (init.json as { result: { serverInfo: { name: string } } }).result;
    assert.equal(initResult.serverInfo.name, 'shannon-tools');

    const listed = await rpcPost(bridge.url, bridge.token, {
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/list',
    });
    const tools = (listed.json as { result: { tools: Array<{ name: string }> } }).result.tools;
    assert.deepEqual(
      tools.map((t) => t.name),
      ['record_item', 'submit_result'],
    );

    const invalid = await rpcPost(bridge.url, bridge.token, {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'record_item', arguments: { value: 'x' } },
    });
    const invalidResult = (invalid.json as { result: { isError: boolean; content: Array<{ text: string }> } }).result;
    assert.equal(invalidResult.isError, true);
    assert.match(invalidResult.content[0]?.text ?? '', /Schema validation failed/);
    assert.equal(recordedValue, '');

    const valid = await rpcPost(bridge.url, bridge.token, {
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'record_item', arguments: { value: 'hello' } },
    });
    const validResult = (valid.json as { result: { isError: boolean; content: Array<{ text: string }> } }).result;
    assert.equal(validResult.isError, false);
    assert.equal(validResult.content[0]?.text, 'Recorded hello');
    assert.equal(recordedValue, 'hello');
    assert.equal(bridge.hasTerminated(), false);

    const submitted = await rpcPost(bridge.url, bridge.token, {
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: 'submit_result', arguments: { ok: true } },
    });
    const submitResult = (submitted.json as { result: { isError: boolean } }).result;
    assert.equal(submitResult.isError, false);
    assert.equal(bridge.hasTerminated(), true);
    assert.deepEqual(calls, [
      'start:record_item',
      'end:record_item:true',
      'start:record_item',
      'end:record_item:false',
      'start:submit_result',
      'end:submit_result:false',
    ]);
  } finally {
    await bridge.close();
  }
});
