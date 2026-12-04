// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isAgyAuthRequiredOutput, NdjsonLineParser, normalizeAgyToolName } from './stream-parser.js';

test('NdjsonLineParser handles split chunks, unknown events, and final result', () => {
  const parser = new NdjsonLineParser();
  const line1 = JSON.stringify({ event: 'init', conversation_id: 'c1', init: { cwd: '/app', tools: [] } });
  const line2 = JSON.stringify({
    event: 'step_update',
    step_update: { step_index: 1, state: 'DONE', step_type: 'agent_response', text_delta: 'hello' },
  });
  const line3 = JSON.stringify({ event: 'future_event', extra: 123 });
  const line4 = JSON.stringify({
    event: 'result',
    result: {
      status: 'SUCCESS',
      response: 'hello',
      num_turns: 1,
      usage: { input_tokens: 10, output_tokens: 5 },
    },
  });

  const payload = `${line1}\n${line2}\n${line3}\n${line4}`;
  const mid = Math.floor(payload.length / 2);

  const part1 = parser.push(payload.slice(0, mid));
  const part2 = parser.push(payload.slice(mid));
  const tail = parser.flush();
  const all = [...part1, ...part2, ...tail];

  assert.equal(all.length, 4);
  assert.equal(all[0]?.event, 'init');
  assert.equal(all[1]?.event, 'step_update');
  assert.equal(all[2]?.event, 'unknown');
  assert.equal(all[3]?.event, 'result');
  if (all[3]?.event === 'result') {
    assert.equal(all[3].result.status, 'SUCCESS');
    assert.equal(all[3].result.usage?.input_tokens, 10);
  }
});

test('isAgyAuthRequiredOutput detects login and missing key prompts', () => {
  assert.equal(isAgyAuthRequiredOutput('Authentication required. Please visit the URL to log in:'), true);
  assert.equal(isAgyAuthRequiredOutput('Error: GEMINI_API_KEY is not set'), true);
  assert.equal(isAgyAuthRequiredOutput('Normal diagnostic output'), false);
});

test('normalizeAgyToolName unwraps MCP server prefixes and built-in aliases', () => {
  const local = new Set(['submit_result', 'report_finding']);
  assert.equal(normalizeAgyToolName('mcp__shannon-tools__submit_result', local), 'submit_result');
  assert.equal(normalizeAgyToolName('mcp_shannon-tools_todo_write', local), 'todo_write');
  assert.equal(normalizeAgyToolName('shannon-tools/report_finding', local), 'report_finding');
  assert.equal(normalizeAgyToolName('run_command', local), 'bash');
  assert.equal(normalizeAgyToolName('write_to_file', local), 'write');
  assert.equal(normalizeAgyToolName('view_file', local), 'read');
});
