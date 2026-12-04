import type { SeverityLevel } from './types';

const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const PR_UNCHANGED: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_CHANGED: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA: Record<string, number> = { N: 0, L: 0.22, H: 0.56 };

function roundUp1Decimal(value: number): number {
  const intInput = Math.round(value * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000;
  }
  return (Math.floor(intInput / 10000) + 1) / 10;
}

/**
 * Computes CVSS v3.0 / v3.1 Base Score from a vector string.
 * Returns undefined if the vector is not a valid CVSS v3 vector.
 */
export function computeCvssV3BaseScore(vector: string): number | undefined {
  if (!vector || (!vector.startsWith('CVSS:3.1/') && !vector.startsWith('CVSS:3.0/'))) {
    return undefined;
  }

  const metrics: Record<string, string> = {};
  for (const part of vector.split('/').slice(1)) {
    const [k, v] = part.split(':');
    if (k && v) {
      metrics[k] = v;
    }
  }

  const av = AV[metrics.AV ?? ''];
  const ac = AC[metrics.AC ?? ''];
  const scope = metrics.S;
  const prMap = scope === 'C' ? PR_CHANGED : scope === 'U' ? PR_UNCHANGED : undefined;
  const pr = prMap?.[metrics.PR ?? ''];
  const ui = UI[metrics.UI ?? ''];
  const c = CIA[metrics.C ?? ''];
  const i = CIA[metrics.I ?? ''];
  const a = CIA[metrics.A ?? ''];

  if (
    av === undefined ||
    ac === undefined ||
    pr === undefined ||
    ui === undefined ||
    c === undefined ||
    i === undefined ||
    a === undefined ||
    (scope !== 'U' && scope !== 'C')
  ) {
    return undefined;
  }

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact =
    scope === 'U'
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

  if (impact <= 0) {
    return 0;
  }

  const exploitability = 8.22 * av * ac * pr * ui;
  const rawScore =
    scope === 'U'
      ? Math.min(impact + exploitability, 10)
      : Math.min(1.08 * (impact + exploitability), 10);

  return roundUp1Decimal(rawScore);
}

export function severityFromCvssScore(score: number): SeverityLevel {
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score > 0) return 'low';
  return 'unknown';
}

export function normalizeSeverityLabel(raw: unknown): SeverityLevel | undefined {
  if (typeof raw !== 'string') return undefined;
  const lower = raw.trim().toLowerCase();
  if (lower === 'critical') return 'critical';
  if (lower === 'high') return 'high';
  if (lower === 'moderate' || lower === 'medium') return 'medium';
  if (lower === 'low') return 'low';
  return undefined;
}

export const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  unknown: 0,
};
