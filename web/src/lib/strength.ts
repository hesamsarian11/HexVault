export type StrengthScore = 0 | 1 | 2 | 3 | 4;

export interface Strength {
  bits: number;
  score: StrengthScore;
  label: string;
}

const LABELS = ["Very weak", "Weak", "Fair", "Strong", "Excellent"] as const;

/** Counts runs of three or more characters that step by +1 or -1 (abc, 321). */
function countRuns(text: string): number {
  let runs = 0;
  let length = 1;
  let direction = 0;
  for (let i = 1; i < text.length; i += 1) {
    const step = text.charCodeAt(i) - text.charCodeAt(i - 1);
    if ((step === 1 || step === -1) && (direction === 0 || direction === step)) {
      direction = step;
      length += 1;
      if (length === 3) runs += 1;
    } else {
      direction = step === 1 || step === -1 ? step : 0;
      length = direction === 0 ? 1 : 2;
    }
  }
  return runs;
}

/**
 * A rough, local estimate. It is a hint for the person typing, not a guarantee:
 * it cannot know whether a password appeared in a breach.
 */
export function estimateStrength(password: string): Strength {
  if (!password) return { bits: 0, score: 0, label: LABELS[0] };
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^A-Za-z0-9]/.test(password)) pool += 33;
  const chars = Array.from(password);
  const unique = new Set(chars).size;
  const effective = unique + (chars.length - unique) * 0.3;
  const raw = effective * Math.log2(Math.max(pool, 2));
  const bits = Math.max(0, Math.round(raw - countRuns(password) * 8));
  let score: StrengthScore = 0;
  if (bits >= 90) score = 4;
  else if (bits >= 64) score = 3;
  else if (bits >= 44) score = 2;
  else if (bits >= 28) score = 1;
  return { bits, score, label: LABELS[score] };
}
