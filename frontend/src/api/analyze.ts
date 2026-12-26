import type { AnalysisReport } from '../types/analysis.ts';

const ANALYZE_ENDPOINT = '/api/v1/analyze';
const REQUEST_TIMEOUT_MS = 30_000;

interface ProblemDetailPayload {
  title?: string;
  status?: number;
  detail?: string;
  code?: string;
}

export class AnalyzeApiError extends Error {
  readonly code: string;
  readonly detail: string;
  readonly status: number;

  constructor(code: string, detail: string, status: number) {
    super(detail);
    this.name = 'AnalyzeApiError';
    this.code = code;
    this.detail = detail;
    this.status = status;
  }
}

export async function analyzePom(pomXml: string): Promise<AnalysisReport> {
  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(ANALYZE_ENDPOINT, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({ pomXml }),
      signal: controller.signal,
    });

    if (!response.ok) {
      const problem = await tryParseProblemDetail(response);
      const code = problem?.code ?? defaultCodeForStatus(response.status);
      const detail =
        problem?.detail ??
        problem?.title ??
        `Request failed with HTTP ${response.status}.`;
      throw new AnalyzeApiError(code, detail, response.status);
    }

    return (await response.json()) as AnalysisReport;
  } catch (err) {
    if (err instanceof AnalyzeApiError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new AnalyzeApiError(
        'TIMEOUT',
        'The analysis request timed out after 30 seconds. Please try again.',
        408,
      );
    }
    throw new AnalyzeApiError(
      'NETWORK_ERROR',
      'Unable to reach the UpgradeLens API. Make sure the backend server is running.',
      0,
    );
  } finally {
    window.clearTimeout(timeoutId);
  }
}

async function tryParseProblemDetail(
  response: Response,
): Promise<ProblemDetailPayload | null> {
  try {
    const data = (await response.json()) as unknown;
    if (data && typeof data === 'object') {
      return data as ProblemDetailPayload;
    }
    return null;
  } catch {
    return null;
  }
}

function defaultCodeForStatus(status: number): string {
  if (status === 404) return 'ENDPOINT_NOT_FOUND';
  if (status === 413) return 'PAYLOAD_TOO_LARGE';
  if (status === 502) return 'UPSTREAM_UNAVAILABLE';
  if (status >= 500) return 'INTERNAL_ERROR';
  return 'BAD_REQUEST';
}
