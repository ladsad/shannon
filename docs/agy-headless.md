# Headless Antigravity CLI (`agy`) Backend

This fork adapts Shannon to run every pipeline phase through inline headless **Antigravity CLI (`agy`)** commands inside the worker container (`SHANNON_AI_MODEL=agy:<model-slug>`), allowing you to run Shannon without paid Anthropic/OpenAI/xAI API keys.

## Why `agy` Runs Inside the Worker Container

Shannon agents execute security tools (`nmap`/network checks, `curl`, `playwright-cli`, `generate-totp`, `set-report-meta`) against a read-only target repo mount (`/app/repos/<name>:ro`) with writable `.shannon/` overlays and `shannon-net` Docker networking. Running `agy` inside the worker container keeps every tool call, network target (`host.docker.internal`), and `:ro` repository isolation intact while replacing only the LLM execution harness.

## Architecture

1. **Docker Image (`Dockerfile`, `entrypoint.sh`)**:
   - Installs the Linux native `agy` binary into `/usr/local/bin/agy` during build.
   - Pre-creates `/tmp/.agy-auth` (persistent OAuth bind mount) and `/tmp/.agy-sessions` (ephemeral per-agent session homes) with `pentest` UID/GID remapping support.
2. **In-Process Streamable HTTP MCP Tool Bridge (`apps/worker/src/ai/agy/mcp-bridge.ts`)**:
   - Shannon agents depend on stateful in-process TypeScript tools (`set_executive_summary`, `report_finding`, `submit_result`, plus confined Capella and Task Formation repository tools).
   - Each headless `agy` session spins up an ephemeral loopback MCP server (`http://127.0.0.1:<port>/mcp`) secured by a random per-session Bearer token, validates tool arguments with TypeBox, executes callbacks in-process, and emits `TraceEmitter` audit events.
3. **Stdin NDJSON Streaming (`apps/worker/src/ai/agy/agy-runner.ts`)**:
   - Invokes `agy --input-format stream-json --output-format stream-json --disable-slash-commands --settings <file>`.
   - Sends prompts over `stdin` (`{"event":"user","message":{"content":...}}`) rather than `-p` argv flags, avoiding Linux `MAX_ARG_STRLEN` (`E2BIG`) limits on 50KB–150KB+ Shannon prompts.
   - Watches `stderr` for unauthenticated OAuth prompts and fails fast (`AUTH_FAILED`) instead of blocking for the 60s interactive timeout.
4. **Parallel Session Isolation (`apps/worker/src/ai/agy/session-env.ts`)**:
   - Temporal runs multiple vulnerability and exploitation lanes concurrently inside one container. Each invocation gets an isolated `HOME=/tmp/.agy-sessions/session-<uuid>` with its own `mcp_config.json`, `session-settings.json`, `enableTerminalSandbox: false` (Docker itself is the sandbox), and `code_path` avoid rules translated to `permissions.deny`.
5. **Full Coverage Across All 6 Shannon AI Entrypoints**:
   - `runPiPrompt` (`pi-executor.ts`) — main recon/vuln/exploit/report agents + auth validation
   - `createPiStructuredGenerationPort` (`structured-generation.ts`) — uses `agy --json-schema`
   - `CapellaAgentExecutor` (`capella-agent-executor.ts`) — read-only confined MCP mode
   - `TaskFormationExecutor` (`task-formation-executor.ts`) — read-only confined MCP mode
   - `validateCredentials` (`preflight.ts`) — live headless `agy` credential + model probe
   - `runCyberAccessVerification` (`temporal/activities.ts`) — cleanly bypassed for `agy`

## Quickstart (WSL2 / Linux / macOS)

1. **Build the worker image and CLI**:
   ```bash
   pnpm install --frozen-lockfile
   pnpm run build
   ./shannon build
   ```
2. **Authenticate `agy` once inside Docker (OAuth)**:
   ```bash
   ./shannon agy-login
   ```
   Open the printed URL in your browser, paste the authorization code back into the terminal, and exit (`Ctrl+D` twice or `/exit`). Credentials persist in `~/.shannon/agy-auth`.
3. **Validate model & credentials**:
   ```bash
   SHANNON_AI_MODEL=agy:gemini-4-neon-high ./shannon start -u http://host.docker.internal:3000 -r /path/to/repo --validate-model
   ```
4. **Run a scan**:
   ```bash
   SHANNON_AI_MODEL=agy:gemini-4-neon-high ./shannon start -u http://host.docker.internal:3000 -r /path/to/repo --follow
   ```

## Alternative Auth Modes

- **Gemini API key**: Set `SHANNON_AI_MODEL=agy:gemini-4-neon-high`, `SHANNON_AGY_AUTH_MODE=gemini-api-key`, and `GEMINI_API_KEY=...` in `.env`.
- **Google Cloud ADC**: Run `gcloud auth application-default login` on the host and set `SHANNON_AI_MODEL=agy:gemini-4-neon-high` and `AGY_ADC_AUTH=true`.
- **Effort override**: Optionally set `SHANNON_AGY_EFFORT=low|medium|high|xhigh|max`.
