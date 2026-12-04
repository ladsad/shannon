// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * High-level Shannon adapter functions connecting the `agy` backend to all
 * Shannon AI execution boundaries:
 * - `runAgyPrompt` (main pentest pipeline + auth validation)
 * - `runAgyStructuredGeneration` (SAST enrichment)
 * - `runAgyCapellaAgent` (confined SAST stages)
 * - `runAgyTaskFormation` (confined task formation)
 * - `probeAgyCredentials` (preflight binary + auth + model check)
 */

import { randomUUID } from 'node:crypto';
import os from 'node:os';
import type { ToolDefinition } from '@earendil-works/pi-coding-agent';
import { Value } from 'typebox/value';
import { fs, path } from 'zx';
import type { AuditSession } from '../../audit/index.js';
import { isLoggableAgentName, type SafeErrorDetails, safeErrorFromUnknown } from '../../audit/safe-fields.js';
import { captureToolInvocation, decideToolOutcome } from '../../audit/trace.js';
import { deliverablesDir } from '../../paths.js';
import { isRetryableFailure, PentestError } from '../../services/error-handling.js';
import type { ActivityLogger } from '../../types/activity-logger.js';
import { ErrorCode, type ProviderFailureCategory } from '../../types/errors.js';
import { err, ok, type Result } from '../../types/result.js';
import { isBrowserAgent } from '../../utils/browser-agents.js';
import { formatTimestamp } from '../../utils/formatting.js';
import { Timer } from '../../utils/metrics.js';
import { createAuditLogger } from '../audit-logger.js';
import { resolveModelSpec } from '../models.js';
import {
  detectExecutionContext,
  formatAssistantOutput,
  formatCompletionMessage,
  formatErrorOutput,
  formatToolCall,
} from '../output-formatters.js';
import {
  CapellaAgentError,
  type CapellaAgentErrorCode,
  type CapellaAgentErrorName,
} from '../pi/capella-agent-executor.js';
import type { CapellaAgentRequest, CapellaAgentResponse, CapellaTool } from '../pi/capella-agent-types.js';
import type { PiPromptResult } from '../pi/pi-executor.js';
import { createGlobTool, createTodoWriteTool } from '../pi/session-tools.js';
import {
  createTaskFormationSourceTools,
  type TaskFormationExecutionContext,
  TaskFormationExecutorError,
  type TaskFormationExecutorRequest,
  type TaskFormationExecutorResult,
  type TaskFormationUsage,
} from '../pi/task-formation-executor.js';
import { TraceEmitter } from '../pi/trace-emitter.js';
import { createProgressManager } from '../progress-manager.js';
import { CAPELLA_REPOSITORY_TOOL_NAMES, isCapellaRepositoryTool } from '../sast/capella/tools/repository-tools.js';
import type { CapellaUsage } from '../sast/types.js';
import type { StructuredGenerationRequest, StructuredGenerationResult } from '../structured-generation.js';
import { type CapturedSubmitTool, createGenericSubmitTool } from '../submit-tool.js';
import {
  AgyAuthError,
  AgyModelNotFoundError,
  AgyTerminationError,
  checkAgyBinaryVersion,
  runAgySession,
} from './agy-runner.js';
import { SHANNON_MCP_SERVER_NAME } from './mcp-bridge.js';
import { agyAuthPresent, readCodePathAvoidPatterns, resolveAgyAuthMode } from './session-env.js';
import type { AgyUsage } from './stream-parser.js';

const MAX_CAPELLA_TOOLS = 32;
const MAX_CAPELLA_TURNS = 1_000;
const MAX_CAPELLA_TIMEOUT_MS = 24 * 60 * 60 * 1_000;
const DEFAULT_TF_TIMEOUT_MS = 30 * 60 * 1_000;
const DEFAULT_TF_MAX_TURNS = 64;
const MAX_TF_TIMEOUT_MS = 30 * 60 * 1_000;
const MAX_TF_MAX_TURNS = 128;

const CAPELLA_COLLECTOR_TOOL_NAMES = new Set([
  'report_finding',
  'record_duplicates',
  'record_review_verdict',
  'record_viability',
  'record_static_confirmation',
  'record_calibration',
]);

const FORBIDDEN_CAPELLA_TOOLS = new Set([
  'bash',
  'browser',
  'edit',
  'glob',
  'ls',
  'network',
  'shell',
  'task',
  'todo',
  'todo_write',
  'web_search',
  'write',
]);

function outputLines(lines: string[]): void {
  for (const line of lines) {
    console.log(line);
  }
}

async function writeErrorLog(
  sourceDir: string,
  error: SafeErrorDetails,
  duration: number,
  turns: number,
  retryable: boolean,
): Promise<void> {
  try {
    const errorLog = {
      timestamp: formatTimestamp(),
      agent: 'agy-executor',
      error: { code: error.code, category: error.category, message: error.message },
      duration,
      turns,
      retryable,
    };
    const logPath = path.join(deliverablesDir(sourceDir), 'error.log');
    await fs.appendFile(logPath, `${JSON.stringify(errorLog)}\n`);
  } catch {
    // Best-effort error log writing.
  }
}

function buildMcpToolDirective(tools: readonly ToolDefinition[]): string {
  if (tools.length === 0) return '';
  const names = tools.map((t) => t.name).join(', ');
  return (
    `\n\n## Shannon MCP Tools\n` +
    `The following Shannon collector/submission tools are provided via the \`${SHANNON_MCP_SERVER_NAME}\` MCP server: ${names}. ` +
    `Call them directly as MCP tools (they may appear prefixed with \`${SHANNON_MCP_SERVER_NAME}\`).`
  );
}

function classifyAgyFailure(error: unknown): {
  code: ErrorCode;
  category: ProviderFailureCategory;
  type: 'AuthenticationError' | 'ConfigurationError' | 'AgentExecutionError';
  retryable: boolean;
  message: string;
} {
  if (error instanceof AgyAuthError) {
    return {
      code: ErrorCode.AUTH_FAILED,
      category: 'authentication',
      type: 'AuthenticationError',
      retryable: false,
      message: error.message,
    };
  }
  if (error instanceof AgyModelNotFoundError) {
    return {
      code: ErrorCode.MODEL_NOT_FOUND,
      category: 'configuration',
      type: 'ConfigurationError',
      retryable: false,
      message: error.message,
    };
  }
  const raw = error instanceof Error ? error.message : String(error);
  if (/rate.?limit|429|quota|resource.?exhausted/iu.test(raw)) {
    return {
      code: ErrorCode.AGENT_EXECUTION_FAILED,
      category: 'rate_limit',
      type: 'AgentExecutionError',
      retryable: true,
      message: 'The provider rate-limited the model request.',
    };
  }
  if (/503|overloaded|unavailable|econnreset|etimedout|timeout/iu.test(raw)) {
    return {
      code: ErrorCode.AGENT_EXECUTION_FAILED,
      category: 'transport',
      type: 'AgentExecutionError',
      retryable: true,
      message: 'The provider request failed because of a transient transport error.',
    };
  }
  return {
    code: ErrorCode.AGENT_EXECUTION_FAILED,
    category: 'unknown',
    type: 'AgentExecutionError',
    retryable: isRetryableFailure(error),
    message: raw.slice(0, 500),
  };
}

/**
 * Drop-in replacement for `runPiPrompt` using headless `agy` + MCP tool bridge.
 */
export async function runAgyPrompt(
  prompt: string,
  sourceDir: string,
  context: string = '',
  description: string = 'Agent analysis',
  agentName: string | null = null,
  auditSession: AuditSession | null = null,
  logger: ActivityLogger,
  callerTools?: ToolDefinition[],
  deliverablesSubdir?: string,
  cancellationSignal?: AbortSignal,
  submitTool?: CapturedSubmitTool,
  attemptNumber: number = 1,
): Promise<PiPromptResult> {
  const timer = new Timer(`agent-${description.toLowerCase().replace(/\s+/g, '-')}`);
  const spec = resolveModelSpec();

  const customTools: ToolDefinition[] = [
    createTodoWriteTool(),
    createGlobTool(sourceDir),
    ...(callerTools ?? []),
    ...(submitTool ? [submitTool.tool] : []),
  ];

  const basePrompt = context ? `${context}\n\n${prompt}` : prompt;
  const fullPrompt = basePrompt + (submitTool?.directive ?? '') + buildMcpToolDirective(customTools);

  const execContext = detectExecutionContext(description);
  const progress = createProgressManager(
    { description, useCleanOutput: execContext.useCleanOutput },
    global.SHANNON_DISABLE_LOADER ?? false,
  );
  const auditLogger = createAuditLogger(auditSession, agentName, attemptNumber);

  logger.info(`Running agy agent (${spec.modelId}): ${description}...`);

  process.env.PLAYWRIGHT_MCP_OUTPUT_DIR = deliverablesSubdir
    ? path.join(sourceDir, path.dirname(deliverablesSubdir), '.playwright-cli')
    : path.join(sourceDir, '.shannon', '.playwright-cli');
  if (deliverablesSubdir) process.env.SHANNON_DELIVERABLES_SUBDIR = deliverablesSubdir;

  const agentNameCandidate = agentName ?? '';
  const parentAgentName = isLoggableAgentName(agentNameCandidate) ? agentNameCandidate : 'pre-recon';
  const workflowLogPath = auditSession?.workflowLogPath;
  const traceEmitter = workflowLogPath
    ? new TraceEmitter(workflowLogPath, { kind: 'agent', agent: parentAgentName })
    : undefined;

  const avoidPatterns = readCodePathAvoidPatterns();
  let turnCount = 0;

  progress.start();

  try {
    const sessionResult = await runAgySession({
      cwd: sourceDir,
      prompt: fullPrompt,
      modelId: spec.modelId,
      mode: 'full',
      tools: customTools,
      includePlaywrightSkill: isBrowserAgent(agentName),
      avoidPatterns,
      signal: cancellationSignal,
      onAssistantText: (text, turn) => {
        turnCount = turn;
        progress.stop();
        outputLines(formatAssistantOutput(text, execContext, turn, description));
        progress.start();
      },
      onToolStart: (toolCallId, toolName, args) => {
        const count = submitTool?.tool.name === toolName ? submitTool.safeCount : undefined;
        traceEmitter?.toolStart(toolCallId, toolName, args, count);
        const toolLines = formatToolCall(toolName, (args as Record<string, unknown>) ?? {}, execContext, description);
        if (toolLines.length > 0) {
          progress.stop();
          outputLines(toolLines);
          progress.start();
        }
      },
      onToolEnd: (toolCallId, _toolName, isError) => {
        traceEmitter?.toolEnd(toolCallId, isError);
      },
    });

    if (sessionResult.status !== 'SUCCESS') {
      throw new PentestError(
        sessionResult.error ?? `agy exited with status ${sessionResult.status}`,
        'unknown',
        true,
        { status: sessionResult.status },
        ErrorCode.AGENT_EXECUTION_FAILED,
      );
    }

    const duration = timer.stop();
    const finalTurns = sessionResult.turns || turnCount || 1;
    progress.finish(formatCompletionMessage(execContext, description, finalTurns, duration));

    const structuredOutput = submitTool?.getCaptured();
    await auditLogger.flush();
    await traceEmitter?.flush();

    return {
      result: sessionResult.response || null,
      success: true,
      duration,
      turns: finalTurns,
      cost: 0,
      inputTokens: sessionResult.usage.input_tokens,
      outputTokens: sessionResult.usage.output_tokens,
      cacheReadTokens: sessionResult.usage.cache_read_tokens ?? 0,
      cacheWriteTokens: 0,
      model: spec.modelId,
      ...(structuredOutput !== undefined && { structuredOutput }),
    };
  } catch (error) {
    const duration = timer.stop();
    const classified = classifyAgyFailure(error);
    const wrapped =
      error instanceof PentestError
        ? error
        : new PentestError(
            classified.message,
            classified.code === ErrorCode.AUTH_FAILED || classified.code === ErrorCode.MODEL_NOT_FOUND
              ? 'config'
              : 'unknown',
            classified.retryable,
            {},
            classified.code,
          );

    const safeError = safeErrorFromUnknown(wrapped, classified.code);
    await auditLogger.logError(safeError, duration, turnCount);
    await auditLogger.flush();
    await traceEmitter?.flush();
    progress.stop();
    outputLines(formatErrorOutput(safeError, execContext, duration, turnCount, wrapped.retryable));
    await writeErrorLog(sourceDir, safeError, duration, turnCount, wrapped.retryable);

    return {
      error: wrapped.message,
      errorType: safeError.code,
      success: false,
      duration,
      turns: turnCount,
      cost: 0,
      retryable: wrapped.retryable,
    };
  }
}

/**
 * Headless `agy --json-schema` implementation of `StructuredGenerationPort.generate`.
 */
export async function runAgyStructuredGeneration(
  request: StructuredGenerationRequest,
): Promise<StructuredGenerationResult> {
  const spec = resolveModelSpec();
  const submitTool = createGenericSubmitTool(request.tool.parametersJsonSchema);

  const promptParts: string[] = [];
  if (request.systemPrompt) {
    promptParts.push(request.systemPrompt);
  }
  promptParts.push(request.userContent);
  promptParts.push(`Return ONLY valid JSON conforming to the required schema (${request.tool.description}).`);

  try {
    const res = await runAgySession({
      cwd: process.cwd(),
      prompt: promptParts.join('\n\n'),
      modelId: spec.modelId,
      mode: 'no-tools',
      jsonSchema: request.tool.parametersJsonSchema,
      signal: request.signal,
    });

    const usage = {
      inputTokens: res.usage.input_tokens,
      outputTokens: res.usage.output_tokens,
      costUsd: 0,
    };

    if (res.status !== 'SUCCESS') {
      const classified = classifyAgyFailure(new Error(res.error ?? `agy status: ${res.status}`));
      return {
        stopReason: 'error',
        toolCalls: [],
        usage,
        errorMessage: classified.message,
        providerFailure: { type: classified.type, retryable: classified.retryable },
      };
    }

    let payload = res.structuredOutput;
    if (payload === undefined && res.response.trim()) {
      try {
        payload = JSON.parse(res.response);
      } catch {
        payload = undefined;
      }
    }

    if (payload === undefined) {
      return { stopReason: 'stop', toolCalls: [], usage };
    }

    if (!Value.Check(submitTool.tool.parameters, payload)) {
      return {
        stopReason: 'toolUse',
        toolCalls: [{ name: submitTool.tool.name, arguments: payload }],
        usage,
      };
    }

    const execute = submitTool.tool.execute as unknown as (id: string, params: unknown) => Promise<unknown>;
    await execute('agy-structured', payload);
    return {
      stopReason: 'toolUse',
      toolCalls: [{ name: submitTool.tool.name, arguments: submitTool.getCaptured() }],
      usage,
    };
  } catch (error) {
    if (error instanceof AgyTerminationError && error.reason === 'cancellation') {
      return {
        stopReason: 'aborted',
        toolCalls: [],
        usage: {
          inputTokens: error.usage.input_tokens,
          outputTokens: error.usage.output_tokens,
          costUsd: 0,
        },
      };
    }
    const classified = classifyAgyFailure(error);
    return {
      stopReason: 'error',
      toolCalls: [],
      usage: { inputTokens: 0, outputTokens: 0, costUsd: 0 },
      errorMessage: classified.message,
      providerFailure: { type: classified.type, retryable: classified.retryable },
    };
  }
}

function toCapellaUsage(usage: AgyUsage, turns: number): CapellaUsage {
  return Object.freeze({
    inputTokens: Math.max(0, usage.input_tokens ?? 0),
    outputTokens: Math.max(0, usage.output_tokens ?? 0),
    cacheReadTokens: Math.max(0, usage.cache_read_tokens ?? 0),
    cacheWriteTokens: 0,
    costUsd: 0,
    turns: Math.max(0, turns),
  });
}

function capellaError(
  name: CapellaAgentErrorName,
  code: CapellaAgentErrorCode,
  message: string,
  retryable: boolean,
  usage?: CapellaUsage,
  providerCategory?: ProviderFailureCategory,
): CapellaAgentError {
  return new CapellaAgentError(name, code, message, retryable, usage, providerCategory);
}

function validateCapellaCallerTools(tools: readonly CapellaTool[], hasOutputSchema: boolean): void {
  const names = new Set<string>();
  for (const tool of tools) {
    const name = tool.name;
    if (!name || names.has(name) || FORBIDDEN_CAPELLA_TOOLS.has(name) || name === 'submit_result') {
      throw capellaError('InvalidInputError', 'INVALID_TOOL_SET', 'Capella tool set contains a forbidden name.', false);
    }
    names.add(name);
    if ((CAPELLA_REPOSITORY_TOOL_NAMES as readonly string[]).includes(name)) {
      if (!isCapellaRepositoryTool(tool)) {
        throw capellaError(
          'InvalidInputError',
          'INVALID_TOOL_SET',
          'Capella repository tools must come from the confined tool factory.',
          false,
        );
      }
      continue;
    }
    if (!CAPELLA_COLLECTOR_TOOL_NAMES.has(name)) {
      throw capellaError(
        'InvalidInputError',
        'INVALID_TOOL_SET',
        'Capella tool set contains an unknown collector.',
        false,
      );
    }
  }
  if (hasOutputSchema && names.has('submit_result')) {
    throw capellaError('InvalidInputError', 'INVALID_TOOL_SET', 'Capella submit_result is executor-owned.', false);
  }
}

/**
 * Headless confined `agy` implementation of `CapellaAgentExecutor.run`.
 */
export async function runAgyCapellaAgent<T>(request: CapellaAgentRequest<T>): Promise<CapellaAgentResponse<T>> {
  if (!Number.isInteger(request.maxTurns) || request.maxTurns < 1 || request.maxTurns > MAX_CAPELLA_TURNS) {
    throw capellaError('InvalidInputError', 'INVALID_REQUEST', 'Capella maxTurns is outside its bounded range.', false);
  }
  if (!Number.isInteger(request.timeoutMs) || request.timeoutMs < 1 || request.timeoutMs > MAX_CAPELLA_TIMEOUT_MS) {
    throw capellaError(
      'InvalidInputError',
      'INVALID_REQUEST',
      'Capella timeoutMs is outside its bounded range.',
      false,
    );
  }
  if (!request.cwd || !request.systemPrompt || !request.userPrompt) {
    throw capellaError('InvalidInputError', 'INVALID_REQUEST', 'Capella request is incomplete.', false);
  }
  if (request.tools.length > MAX_CAPELLA_TOOLS) {
    throw capellaError('InvalidInputError', 'INVALID_TOOL_SET', 'Capella tool count exceeds its bounded limit.', false);
  }
  validateCapellaCallerTools(request.tools, request.outputSchema !== undefined);

  if (request.signal.aborted) {
    throw request.signal.reason instanceof Error
      ? request.signal.reason
      : new DOMException('Capella session cancelled.', 'AbortError');
  }

  let submissionCount = 0;
  let invalidSubmission = false;
  let submissionValue: unknown;
  const { Value } = await import('typebox/value');
  const { defineTool } = await import('@earendil-works/pi-coding-agent');

  const submitTool = request.outputSchema
    ? defineTool({
        name: 'submit_result',
        label: 'Submit result',
        description: 'Return the final structured result exactly once.',
        promptSnippet: 'submit_result: return the final structured result exactly once',
        promptGuidelines: ['Call submit_result exactly once as the final action. Do not print JSON as text.'],
        parameters: request.outputSchema,
        async execute(_toolCallId, parameters) {
          if (!request.outputSchema || !Value.Check(request.outputSchema, parameters)) {
            invalidSubmission = true;
            throw capellaError(
              'AgentExecutionError',
              'INVALID_RESULT',
              'Capella submit_result arguments failed schema validation.',
              true,
            );
          }
          submissionCount += 1;
          if (submissionCount === 1) submissionValue = parameters;
          return {
            content: [{ type: 'text' as const, text: 'Result submitted.' }],
            details: undefined,
            terminate: true,
          };
        },
      })
    : undefined;

  const customTools = [...request.tools, ...(submitTool ? [submitTool] : [])];
  const fullPrompt =
    `${request.systemPrompt}\n\n${request.userPrompt}` +
    (submitTool
      ? '\n\nYou MUST call submit_result exactly once as your final action. Do not output JSON as text.'
      : '') +
    buildMcpToolDirective(customTools);

  const spec = resolveModelSpec();
  const traceLog = request.log;
  const pendingTrace = new Map<string, { readonly tool: string; readonly startedAt: number }>();
  let operationCount = 0;
  const startedAt = Date.now();

  try {
    const res = await runAgySession({
      cwd: request.cwd,
      prompt: fullPrompt,
      modelId: spec.modelId,
      mode: 'confined-mcp-only',
      tools: customTools,
      timeoutMs: request.timeoutMs,
      maxTurns: request.maxTurns,
      signal: request.signal,
      stopWhenTerminated: () => submissionCount >= 1,
      onToolStart: (toolCallId, toolName, args) => {
        operationCount += 1;
        if (traceLog !== undefined) {
          const invocation = captureToolInvocation(toolName, args);
          pendingTrace.set(toolCallId, { tool: toolName, startedAt: Date.now() });
          if (invocation !== undefined) traceLog.toolCall(invocation);
        }
      },
      onToolEnd: (toolCallId, _toolName, isError) => {
        if (traceLog !== undefined) {
          const pending = pendingTrace.get(toolCallId);
          if (pending !== undefined) {
            pendingTrace.delete(toolCallId);
            const outcome = decideToolOutcome(pending.tool, isError, Date.now() - pending.startedAt, undefined);
            if (outcome !== undefined) traceLog.toolOutcome(outcome);
          }
        }
      },
    });

    const usage = toCapellaUsage(res.usage, res.turns);

    if (invalidSubmission && submissionCount === 0) {
      throw capellaError(
        'AgentExecutionError',
        'INVALID_RESULT',
        'Capella submit_result arguments failed schema validation.',
        true,
        usage,
      );
    }
    if (submissionCount > 1) {
      throw capellaError(
        'AgentExecutionError',
        'DUPLICATE_RESULT',
        'An agentic SAST step returned its result twice.',
        true,
        usage,
      );
    }
    if (res.status !== 'SUCCESS') {
      const classified = classifyAgyFailure(new Error(res.error ?? `agy status: ${res.status}`));
      throw capellaError(
        classified.type,
        'PROVIDER_FAILURE',
        classified.message,
        classified.retryable,
        usage,
        classified.category,
      );
    }
    if (request.outputSchema !== undefined) {
      if (submissionCount !== 1 || submissionValue === undefined) {
        throw capellaError(
          'AgentExecutionError',
          'MISSING_RESULT',
          'Capella session ended without one structured result.',
          true,
          usage,
        );
      }
      traceLog?.sessionComplete(Date.now() - startedAt, res.turns, operationCount);
      return { output: submissionValue as T, usage };
    }

    traceLog?.sessionComplete(Date.now() - startedAt, res.turns, operationCount);
    return { output: undefined as T, usage };
  } catch (error) {
    if (error instanceof CapellaAgentError) throw error;
    if (error instanceof AgyTerminationError) {
      const usage = toCapellaUsage(error.usage, error.turns);
      if (error.reason === 'cancellation') {
        throw request.signal.reason instanceof Error
          ? request.signal.reason
          : new DOMException('Capella session cancelled.', 'AbortError');
      }
      if (error.reason === 'timeout') {
        throw capellaError('AgentExecutionError', 'TIMEOUT', 'Capella session timed out.', true, usage);
      }
      throw capellaError(
        'AgentExecutionError',
        'TURN_LIMIT',
        'An agentic SAST step ran out of turns before finishing.',
        true,
        usage,
      );
    }
    const classified = classifyAgyFailure(error);
    throw capellaError(
      classified.type,
      'PROVIDER_FAILURE',
      classified.message,
      classified.retryable,
      undefined,
      classified.category,
    );
  }
}

function toTaskFormationUsage(usage: AgyUsage): TaskFormationUsage {
  return {
    costUsd: 0,
    inputTokens: Math.max(0, usage.input_tokens ?? 0),
    outputTokens: Math.max(0, usage.output_tokens ?? 0),
  };
}

function tfLog(
  level: 'info' | 'warn',
  correlation: TaskFormationExecutionContext | undefined,
  fields: Record<string, unknown>,
): void {
  console[level](
    JSON.stringify({
      component: 'task-formation-executor',
      executionKey: correlation?.executionKey ?? randomUUID(),
      attempt: correlation?.attempt ?? null,
      stage: correlation?.stage ?? 'task-formation',
      class: correlation?.vulnerabilityClass ?? 'unknown',
      ...fields,
    }),
  );
}

/**
 * Headless confined `agy` implementation of `TaskFormationExecutor.run`.
 */
export async function runAgyTaskFormation(request: TaskFormationExecutorRequest): Promise<TaskFormationExecutorResult> {
  const timeoutMs = request.timeoutMs ?? DEFAULT_TF_TIMEOUT_MS;
  const maxTurns = request.maxTurns ?? DEFAULT_TF_MAX_TURNS;

  if (!request.cwd || !request.systemPrompt || !request.modelContext) {
    throw new TaskFormationExecutorError({
      code: 'INVALID_REQUEST',
      message: 'Task-formation executor input is incomplete.',
      retryable: false,
      failureKind: 'input',
    });
  }
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_TF_TIMEOUT_MS) {
    throw new TaskFormationExecutorError({
      code: 'INVALID_TIMEOUT',
      message: `Task-formation timeout must be a positive integer no greater than ${MAX_TF_TIMEOUT_MS} milliseconds.`,
      retryable: false,
      failureKind: 'input',
    });
  }
  if (!Number.isInteger(maxTurns) || maxTurns < 1 || maxTurns > MAX_TF_MAX_TURNS) {
    throw new TaskFormationExecutorError({
      code: 'INVALID_TURN_LIMIT',
      message: 'Task-formation turn limit is outside its bounded range.',
      retryable: false,
      failureKind: 'input',
    });
  }
  if (request.signal.aborted) {
    throw request.signal.reason instanceof Error
      ? request.signal.reason
      : new DOMException('Task formation was cancelled.', 'AbortError');
  }

  const spec = resolveModelSpec();
  const sourceTools = await createTaskFormationSourceTools({
    cwd: request.cwd,
    deniedPaths: request.deniedPaths,
  });
  const customTools = [...sourceTools, request.submitTool.tool];
  const registeredTools = Object.freeze(customTools.map((t) => t.name));
  const fullPrompt =
    `${request.systemPrompt}${request.submitTool.directive ?? ''}` +
    buildMcpToolDirective(customTools) +
    `\n\n${request.modelContext}`;

  tfLog('info', request.correlation, {
    event: 'started',
    provider: spec.providerId,
    model: spec.modelId,
    tools: registeredTools,
  });

  try {
    const res = await runAgySession({
      cwd: request.cwd,
      prompt: fullPrompt,
      modelId: spec.modelId,
      mode: 'confined-mcp-only',
      tools: customTools,
      timeoutMs,
      maxTurns,
      signal: request.signal,
      stopWhenTerminated: () => request.submitTool.getAcceptedCount() >= 1,
    });

    const usage = toTaskFormationUsage(res.usage);

    if (request.submitTool.getAcceptedCount() > 1) {
      throw new TaskFormationExecutorError({
        code: 'DUPLICATE_ACCEPTED_SUBMISSION',
        message: 'Task formation accepted more than one submission.',
        retryable: true,
        failureKind: 'model',
        fallbackReason: 'retryable_model_failure',
        usage,
        modelCalls: 1,
      });
    }
    if (res.status !== 'SUCCESS') {
      const classified = classifyAgyFailure(new Error(res.error ?? `agy status: ${res.status}`));
      throw new TaskFormationExecutorError({
        code: classified.type === 'AuthenticationError' ? 'PROVIDER_AUTHENTICATION_FAILURE' : 'PROVIDER_FAILURE',
        message: classified.message,
        retryable: classified.retryable,
        failureKind: 'model',
        ...(classified.retryable && { fallbackReason: 'retryable_model_failure' }),
        usage,
        modelCalls: 1,
      });
    }

    const output = request.submitTool.getCaptured();
    if (request.submitTool.getAcceptedCount() !== 1 || output === undefined) {
      throw new TaskFormationExecutorError({
        code: 'MISSING_ACCEPTED_SUBMISSION',
        message: 'Task formation ended without one accepted submission.',
        retryable: true,
        failureKind: 'model',
        fallbackReason: 'missing_accepted_submission',
        usage,
        modelCalls: 1,
      });
    }

    tfLog('info', request.correlation, { event: 'finished', outcome: 'succeeded', usage });
    return {
      output,
      usage,
      providerId: spec.providerId,
      modelId: spec.modelId,
      modelCalls: 1,
      registeredTools,
    };
  } catch (error) {
    if (error instanceof TaskFormationExecutorError) throw error;
    if (error instanceof AgyTerminationError) {
      const usage = toTaskFormationUsage(error.usage);
      if (error.reason === 'cancellation') {
        throw request.signal.reason instanceof Error
          ? request.signal.reason
          : new DOMException('Task formation was cancelled.', 'AbortError');
      }
      if (error.reason === 'timeout') {
        throw new TaskFormationExecutorError({
          code: 'MODEL_STAGE_TIMEOUT',
          message: 'Task formation exceeded its model-stage timeout.',
          retryable: true,
          failureKind: 'model',
          fallbackReason: 'model_stage_timeout',
          usage,
          modelCalls: 1,
        });
      }
      throw new TaskFormationExecutorError({
        code: 'TURN_LIMIT',
        message: 'Task formation exhausted its bounded model turn limit.',
        retryable: true,
        failureKind: 'model',
        fallbackReason: 'retryable_model_failure',
        usage,
        modelCalls: 1,
      });
    }

    const classified = classifyAgyFailure(error);
    throw new TaskFormationExecutorError({
      code:
        classified.type === 'AuthenticationError'
          ? 'PROVIDER_AUTHENTICATION_FAILURE'
          : classified.type === 'ConfigurationError'
            ? 'MODEL_CONFIGURATION_FAILURE'
            : 'MODEL_SESSION_FAILURE',
      message: classified.message,
      retryable: classified.retryable,
      failureKind: classified.type === 'ConfigurationError' ? 'input' : 'model',
      ...(classified.retryable && { fallbackReason: 'retryable_model_failure' }),
    });
  }
}

/**
 * Preflight check for `SHANNON_AI_MODEL=agy:<model-slug>`.
 * Verifies the `agy` binary, credential presence, and executes a single minimal
 * no-tools headless prompt so invalid model slugs or expired sessions fail fast.
 */
export async function probeAgyCredentials(
  modelId: string,
  logger: ActivityLogger,
): Promise<Result<void, PentestError>> {
  let version: string;
  try {
    version = await checkAgyBinaryVersion();
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return err(
      new PentestError(
        `Antigravity CLI (agy) binary is unavailable in the worker container: ${detail}`,
        'config',
        false,
        { detail },
        ErrorCode.AUTH_FAILED,
      ),
    );
  }

  const authMode = resolveAgyAuthMode();
  logger.info(`Antigravity CLI: v${version} (auth=${authMode}, model=${modelId})`);

  if (!agyAuthPresent()) {
    const guidance =
      authMode === 'gemini-api-key'
        ? 'Set GEMINI_API_KEY in .env or export it.'
        : authMode === 'adc'
          ? 'Run gcloud auth application-default login and mount ADC credentials.'
          : "Run './shannon agy-login' to authenticate Antigravity CLI inside Docker.";
    return err(
      new PentestError(
        `No credentials found for provider "agy" (${authMode}). ${guidance}`,
        'config',
        false,
        { authMode },
        ErrorCode.AUTH_FAILED,
      ),
    );
  }

  logger.info(`Validating agy (${authMode}) via headless probe...`);
  try {
    const res = await runAgySession({
      cwd: os.tmpdir(),
      prompt: 'Reply with OK.',
      modelId,
      mode: 'no-tools',
      timeoutMs: 60_000,
    });

    if (res.status !== 'SUCCESS') {
      const msg = res.error ?? `agy probe returned status ${res.status}`;
      const isModelErr = /invalid model selection|not recognized as a known model/iu.test(msg);
      return err(
        new PentestError(
          `agy validation failed: ${msg}`,
          isModelErr ? 'config' : 'unknown',
          !isModelErr,
          { authMode, modelId },
          isModelErr ? ErrorCode.MODEL_NOT_FOUND : ErrorCode.AGENT_EXECUTION_FAILED,
        ),
      );
    }

    logger.info(`agy (${authMode}) OK`);
    return ok(undefined);
  } catch (error) {
    const classified = classifyAgyFailure(error);
    return err(
      new PentestError(
        `agy validation failed: ${classified.message}`,
        classified.code === ErrorCode.AUTH_FAILED || classified.code === ErrorCode.MODEL_NOT_FOUND
          ? 'config'
          : 'unknown',
        classified.retryable,
        { authMode, modelId },
        classified.code,
      ),
    );
  }
}
