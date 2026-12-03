import { estimateStrength } from "./strength.ts";

export interface AuditEntry {
  id: string;
  name: string;
  password: string;
  url: string;
  hasTotp: boolean;
  updatedUnix: number;
}

export interface AuditFinding {
  id: string;
  name: string;
}

export interface AuditReport {
  total: number;
  weak: AuditFinding[];
  reused: { names: AuditFinding[] }[];
  noSecondStep: AuditFinding[];
  old: AuditFinding[];
  score: number;
}

const OLD_AFTER_SECONDS = 365 * 24 * 3600;

/** Runs entirely in memory on entries the person already decrypted. Nothing leaves the page. */
export function auditEntries(entries: AuditEntry[], nowUnix: number = Date.now() / 1000): AuditReport {
  const weak: AuditFinding[] = [];
  const old: AuditFinding[] = [];
  const noSecondStep: AuditFinding[] = [];
  const byPassword = new Map<string, AuditFinding[]>();

  for (const entry of entries) {
    const finding = { id: entry.id, name: entry.name };
    if (estimateStrength(entry.password).score <= 1) weak.push(finding);
    if (nowUnix - entry.updatedUnix > OLD_AFTER_SECONDS) old.push(finding);
    if (entry.url && !entry.hasTotp) noSecondStep.push(finding);
    if (entry.password) {
      const group = byPassword.get(entry.password) ?? [];
      group.push(finding);
      byPassword.set(entry.password, group);
    }
  }

  const reused = [...byPassword.values()].filter((group) => group.length > 1).map((names) => ({ names }));
  const reusedCount = reused.reduce((sum, group) => sum + group.names.length, 0);
  const problems = weak.length * 2 + reusedCount * 2 + old.length + noSecondStep.length * 0.5;
  const score = entries.length === 0 ? 100 : Math.max(0, Math.round(100 - (problems / entries.length) * 25));

  return { total: entries.length, weak, reused, noSecondStep, old, score };
}
