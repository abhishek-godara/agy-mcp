import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { AGY_SANDBOX_MODES, type AppConfig } from '../config.js';
import type { JobManager } from '../jobs/manager.js';
import { AGY_EFFORT_LEVELS } from '../jobs/types.js';
import { assertCallerPathAllowed } from '../security/access-policy.js';
import { runGuardedTool } from '../security/guardrails.js';
import { logTailLinesAliasFields, workingDirAliasFields } from './schema-primitives.js';
import { jsonResult } from './tool-result.js';

export interface AgentToolsDeps {
  config: AppConfig;
  jobManager: JobManager;
}

export function registerAgentTools(server: McpServer, deps: AgentToolsDeps): void {
  server.registerTool(
    'start_agent_task',
    {
      title: 'Start Async Antigravity Agent Task (Headless -p)',
      description:
        'Launches an asynchronous non-interactive `agy -p` task inside ALLOWED_WORKSPACE_ROOT and returns a job_id immediately. Use agy_cli_launch_terminal instead when you want a visible interactive CLI terminal on the user PC.',
      inputSchema: {
        ...workingDirAliasFields({
          description: 'Workspace directory path inside ALLOWED_WORKSPACE_ROOT',
        }),
        prompt: z.string().min(1).describe('Task prompt passed to `agy -p`'),
        model: z
          .string()
          .min(1)
          .optional()
          .describe('Optional model slug passed via `--model` (e.g. gemini-4-hydrogen-high)'),
        mode: z
          .enum(AGY_SANDBOX_MODES)
          .optional()
          .describe('Execution mode: auto | accept-edits | plan | default (default omits --mode)'),
        effort: z
          .enum(AGY_EFFORT_LEVELS)
          .optional()
          .describe('Reasoning effort: low | medium | high | xhigh | max'),
        sandbox: z
          .boolean()
          .optional()
          .describe('Whether to pass `--sandbox` (defaults to server AGY_USE_SANDBOX setting)'),
        skip_permissions: z
          .boolean()
          .optional()
          .describe('Whether to pass `--dangerously-skip-permissions` (defaults to AGY_SKIP_PERMISSIONS)'),
        continue_recent: z
          .boolean()
          .optional()
          .describe('Pass `--continue` (-c) to continue the most recent conversation'),
        conversation_id: z
          .string()
          .min(1)
          .optional()
          .describe('Resume a previous conversation ID via `--conversation` (-r)'),
        add_dirs: z
          .array(z.string().min(1))
          .max(12)
          .optional()
          .describe('Additional workspace directories inside ALLOWED_WORKSPACE_ROOT via `--add-dir`'),
        agent: z.string().min(1).optional().describe('Custom agent name passed via `--agent`'),
        project: z.string().min(1).optional().describe('Project ID or name passed via `--project`'),
      },
    },
    async (args, extra) => {
      const targetDir = args.working_dir ?? args.project_path;
      return runGuardedTool(
        deps.config,
        {
          tool: 'start_agent_task',
          category: 'agent',
          action: 'start_headless',
          target: targetDir,
          requireAdmin: true,
          extra,
          workingDir: targetDir,
          requestDetails: {
            project_path: targetDir,
            prompt_preview: args.prompt.slice(0, 140),
            model: args.model,
            effort: args.effort,
          },
        },
        async (caller) => {
          if (!targetDir) {
            throw new Error(
              'Invalid arguments for "start_agent_task": missing required parameter "working_dir" (accepted aliases: project_path).'
            );
          }
          if (deps.config.agyStrictVisibleMode) {
            throw new Error(
              'Blocked headless start_agent_task: visible-only mode is active (AGY_STRICT_VISIBLE_MODE=true). Launch and prompt a visible Antigravity CLI terminal via agy_cli_launch_terminal and agy_cli_prompt_terminal instead.'
            );
          }
          assertCallerPathAllowed(caller, targetDir, deps.config);
          if (args.add_dirs) {
            for (const dir of args.add_dirs) {
              assertCallerPathAllowed(caller, dir, deps.config);
            }
          }
          const result = await deps.jobManager.startJob({ ...args, project_path: targetDir });
          return jsonResult({ ...result });
        }
      );
    }
  );

  server.registerTool(
    'get_task_status',
    {
      title: 'Get Async Agent Task Status',
      description:
        'Polls the status, duration, recent log tail, summary, exit code, and quota guidance for an async agent job.',
      inputSchema: {
        job_id: z.string().min(1).describe('Job ID returned by start_agent_task'),
        ...logTailLinesAliasFields({
          min: 0,
          max: 5000,
          defaultValue: 50,
          description: 'Maximum number of recent log lines to include (default: 50)',
        }),
      },
      annotations: {
        readOnlyHint: true,
      },
    },
    async (args, extra) =>
      runGuardedTool(
        deps.config,
        {
          tool: 'get_task_status',
          category: 'agent',
          action: 'status',
          target: args.job_id,
          mutating: false,
          requireAdmin: true,
          extra,
        },
        async () => {
          const result = deps.jobManager.getJobStatus(
            args.job_id,
            args.log_tail_lines ?? args.tail_lines
          );
          return jsonResult({ ...result });
        }
      )
  );

  server.registerTool(
    'list_tasks',
    {
      title: 'List Async Agent Tasks',
      description: 'Lists active (running/queued) and recent finished async agent jobs with concise metadata.',
      annotations: {
        readOnlyHint: true,
      },
    },
    async (extra) =>
      runGuardedTool(
        deps.config,
        {
          tool: 'list_tasks',
          category: 'agent',
          action: 'list',
          mutating: false,
          requireAdmin: true,
          extra,
        },
        async () => {
          const result = deps.jobManager.listJobs();
          return jsonResult({ ...result });
        }
      )
  );

  server.registerTool(
    'cancel_task',
    {
      title: 'Cancel Async Agent Task',
      description:
        'Terminates a queued or running async agent job (killing the full process tree on Windows) and returns the updated job state.',
      inputSchema: {
        job_id: z.string().min(1).describe('Job ID to cancel'),
      },
    },
    async (args, extra) =>
      runGuardedTool(
        deps.config,
        {
          tool: 'cancel_task',
          category: 'agent',
          action: 'cancel',
          target: args.job_id,
          requireAdmin: true,
          extra,
        },
        async () => {
          const result = await deps.jobManager.cancelJob(args.job_id);
          return jsonResult({ ...result });
        }
      )
  );
}
