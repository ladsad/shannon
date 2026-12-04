// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { defineTool } from '@earendil-works/pi-coding-agent';
import { Type } from 'typebox';
import { startMcpToolBridge } from './mcp-bridge.js';
import { buildAgySettings, prepareAgySessionEnv, resolveAgyAuthMode } from './session-env.js';

test('buildAgySettings sets strict permissions for confined-mcp-only and no-tools modes', () => {
  const confined = buildAgySettings({
    cwd: '/app/repos/target',
    mode: 'confined-mcp-only',
    authMode: 'oauth',
  });
  assert.equal(confined.useDangerouslySkipPermissions, false);
  const confinedPerms = confined.settings.permissions as { allow: string[]; deny: string[] };
  assert.deepEqual(confinedPerms.allow, ['mcp(shannon-tools/*)']);
  assert.ok(confinedPerms.deny.includes('command(*)'));
  assert.ok(confinedPerms.deny.includes('read_file(*)'));
  assert.ok(confinedPerms.deny.includes('write_file(*)'));

  const noTools = buildAgySettings({
    cwd: '/tmp',
    mode: 'no-tools',
    authMode: 'gemini-api-key',
  });
  assert.equal(noTools.useDangerouslySkipPermissions, false);
  assert.equal(noTools.settings.modelProvider, 'gemini');
  const noToolsPerms = noTools.settings.permissions as { allow: string[]; deny: string[] };
  assert.deepEqual(noToolsPerms.allow, []);
  assert.ok(noToolsPerms.deny.includes('mcp(*)'));

  const fullWithAvoid = buildAgySettings({
    cwd: '/app/repos/target',
    mode: 'full',
    authMode: 'oauth',
    avoidPatterns: ['secrets/*', '*/.env'],
  });
  assert.equal(fullWithAvoid.useDangerouslySkipPermissions, false);
  const avoidPerms = fullWithAvoid.settings.permissions as { allow: string[]; deny: string[] };
  assert.ok(avoidPerms.deny.includes('read_file(secrets/*)'));
  assert.ok(avoidPerms.deny.includes('write_file(*/.env)'));
});

test('prepareAgySessionEnv isolates parallel session homes and cleans up cleanly', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'shannon-agy-test-'));
  const authDir = path.join(tmpRoot, 'auth');
  const sessionsRoot = path.join(tmpRoot, 'sessions');
  fs.mkdirSync(path.join(authDir, '.gemini'), { recursive: true });
  fs.writeFileSync(path.join(authDir, '.gemini', 'oauth_creds.json'), '{"ok":true}');

  const tool = defineTool({
    name: 'ping_tool',
    label: 'Ping',
    description: 'Ping test',
    parameters: Type.Object({}),
    async execute() {
      return { content: [{ type: 'text', text: 'pong' }], details: undefined };
    },
  });
  const bridge = await startMcpToolBridge({ tools: [tool] });

  try {
    const env1 = await prepareAgySessionEnv({
      cwd: tmpRoot,
      mode: 'full',
      mcpBridge: bridge,
      authDir,
      sessionsRoot,
    });
    const env2 = await prepareAgySessionEnv({
      cwd: tmpRoot,
      mode: 'full',
      mcpBridge: bridge,
      authDir,
      sessionsRoot,
    });

    assert.notEqual(env1.sessionHome, env2.sessionHome);
    assert.ok(fs.existsSync(env1.settingsPath));
    assert.ok(fs.existsSync(path.join(env1.sessionHome, '.gemini', 'config', 'mcp_config.json')));

    const mcpJson = JSON.parse(
      fs.readFileSync(path.join(env1.sessionHome, '.gemini', 'config', 'mcp_config.json'), 'utf8'),
    ) as { mcpServers: Record<string, { serverUrl: string; tools: Record<string, { eager: boolean }> }> };
    assert.equal(mcpJson.mcpServers['shannon-tools']?.serverUrl, bridge.url);
    assert.equal(mcpJson.mcpServers['shannon-tools']?.tools.ping_tool?.eager, true);

    await env1.cleanup();
    await env2.cleanup();
    assert.equal(fs.existsSync(env1.sessionHome), false);
    assert.equal(fs.existsSync(env2.sessionHome), false);
  } finally {
    await bridge.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('resolveAgyAuthMode honors explicit override and auto precedence', () => {
  const prevMode = process.env.SHANNON_AGY_AUTH_MODE;
  const prevKey = process.env.GEMINI_API_KEY;
  const prevAdc = process.env.AGY_ADC_AUTH;
  try {
    delete process.env.SHANNON_AGY_AUTH_MODE;
    delete process.env.GEMINI_API_KEY;
    delete process.env.AGY_ADC_AUTH;
    assert.equal(resolveAgyAuthMode(), 'oauth');

    process.env.GEMINI_API_KEY = 'test-key';
    assert.equal(resolveAgyAuthMode(), 'gemini-api-key');

    process.env.SHANNON_AGY_AUTH_MODE = 'oauth';
    assert.equal(resolveAgyAuthMode(), 'oauth');
  } finally {
    if (prevMode === undefined) delete process.env.SHANNON_AGY_AUTH_MODE;
    else process.env.SHANNON_AGY_AUTH_MODE = prevMode;
    if (prevKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevKey;
    if (prevAdc === undefined) delete process.env.AGY_ADC_AUTH;
    else process.env.AGY_ADC_AUTH = prevAdc;
  }
});
