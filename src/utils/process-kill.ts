import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export interface ProcessHandleLike {
  pid?: number;
  killed?: boolean;
  exitCode?: number | null;
  kill: (signal?: NodeJS.Signals | number) => boolean;
}

export interface KillTargetOptions {
  pid?: number;
  processName?: string;
  tree?: boolean;
  timeoutMs?: number;
}

/**
 * Executes Windows `taskkill.exe` with `shell: false` for a target PID or process image name.
 */
export async function execWindowsTaskkill(
  opts: KillTargetOptions
): Promise<{ stdout: string; stderr: string; output: string }> {
  const tkArgs: string[] = [];
  if (opts.pid !== undefined) {
    tkArgs.push('/PID', String(opts.pid));
  } else if (opts.processName) {
    const img = opts.processName.toLowerCase().endsWith('.exe')
      ? opts.processName
      : `${opts.processName}.exe`;
    tkArgs.push('/IM', img);
  } else {
    throw new Error('Provide either pid or processName to terminate.');
  }
  if (opts.tree ?? true) {
    tkArgs.push('/T');
  }
  tkArgs.push('/F');

  const { stdout, stderr } = await execFileAsync('taskkill.exe', tkArgs, {
    shell: false,
    windowsHide: true,
    timeout: opts.timeoutMs ?? 10000,
  });
  return {
    stdout,
    stderr,
    output: (stdout || stderr).trim(),
  };
}

/**
 * Best-effort process-tree termination accepting either a numeric PID or a ChildProcess handle.
 * On Windows uses `taskkill.exe /PID <pid> /T /F` (`shell: false`), falling back to signal kills.
 */
export async function killProcessTree(
  target: number | ProcessHandleLike,
  opts?: { tree?: boolean; timeoutMs?: number }
): Promise<void> {
  const pid = typeof target === 'number' ? target : target.pid;
  const handle = typeof target === 'number' ? undefined : target;

  if (process.platform === 'win32' && typeof pid === 'number' && pid > 0) {
    try {
      await execWindowsTaskkill({
        pid,
        tree: opts?.tree ?? true,
        timeoutMs: opts?.timeoutMs ?? 5000,
      });
      return;
    } catch {
      if (handle && handle.exitCode === null && !handle.killed) {
        try {
          handle.kill('SIGKILL');
        } catch {
          try {
            handle.kill();
          } catch {
            // Process already terminated
          }
        }
      }
      return;
    }
  }

  if (handle) {
    try {
      handle.kill('SIGTERM');
    } catch {
      // Ignore if already exited
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
    if (handle.exitCode === null && !handle.killed) {
      try {
        handle.kill('SIGKILL');
      } catch {
        // Ignore if already exited
      }
    }
    return;
  }

  if (typeof pid === 'number' && pid > 0) {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // Process already terminated
    }
  }
}
