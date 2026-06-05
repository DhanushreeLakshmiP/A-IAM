/**
 * CLI utility functions for AgentIAM CLI — Sprint 6 Task 6.3
 */

export function getBaseUrl(cmd: any): string {
  const opts = cmd.optsWithGlobals?.() || cmd.opts?.() || {};
  return opts.baseUrl || process.env.AGENTIAM_BASE_URL || 'http://localhost:3000';
}

export function getHeaders(cmd: any): Record<string, string> {
  const opts = cmd.optsWithGlobals?.() || cmd.opts?.() || {};
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  const token = opts.token || process.env.AGENTIAM_TOKEN;
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  return headers;
}

export function getFormat(cmd: any): string {
  const opts = cmd.optsWithGlobals?.() || cmd.opts?.() || {};
  return opts.format || 'table';
}

export async function apiRequest(
  cmd: any,
  method: string,
  path: string,
  body?: unknown,
): Promise<any> {
  const baseUrl = getBaseUrl(cmd).replace(/\/$/, '');
  const url = `${baseUrl}/api/v1${path}`;
  const headers = getHeaders(cmd);

  const response = await fetch(url, {
    method,
    headers,
    ...(body ? { body: JSON.stringify(body) } : {}),
  });

  if (!response.ok) {
    const error = await response.json().catch(() => ({ message: response.statusText }));
    throw new Error(`API Error (${response.status}): ${error.message || JSON.stringify(error)}`);
  }

  return response.json();
}

export function formatTable(data: Record<string, unknown>[], columns?: string[]): string {
  if (data.length === 0) return 'No results found.';

  const cols = columns || Object.keys(data[0]);
  const widths = cols.map((col) => {
    const maxDataWidth = Math.max(...data.map((row) => String(row[col] ?? '').length));
    return Math.max(col.length, Math.min(maxDataWidth, 40));
  });

  const header = cols.map((col, i) => col.padEnd(widths[i])).join('  ');
  const separator = widths.map((w) => '-'.repeat(w)).join('  ');
  const rows = data.map((row) =>
    cols
      .map((col, i) => {
        const val = String(row[col] ?? '');
        return val.length > 40 ? val.slice(0, 37) + '...' : val.padEnd(widths[i]);
      })
      .join('  '),
  );

  return [header, separator, ...rows].join('\n');
}

export function output(cmd: any, data: unknown, tableColumns?: string[]): void {
  const format = getFormat(cmd);

  if (format === 'json') {
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (Array.isArray(data)) {
    console.log(formatTable(data, tableColumns));
  } else if (typeof data === 'object' && data !== null) {
    const obj = data as Record<string, unknown>;
    if (obj.data && Array.isArray(obj.data)) {
      console.log(formatTable(obj.data as Record<string, unknown>[], tableColumns));
      if (obj.meta) {
        const meta = obj.meta as Record<string, unknown>;
        console.log(`\nPage ${meta.page}/${meta.totalPages} (${meta.total} total)`);
      }
    } else {
      for (const [key, value] of Object.entries(obj)) {
        const displayValue = typeof value === 'object' ? JSON.stringify(value) : String(value);
        console.log(`${key}: ${displayValue}`);
      }
    }
  } else {
    console.log(data);
  }
}

export function handleError(error: unknown): void {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`Error: ${message}`);
  process.exit(1);
}
