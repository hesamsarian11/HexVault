import { useId, useState } from "react";
import type { ReactNode } from "react";
import type { KdfChoice } from "../api";
import { estimateStrength } from "../lib/strength";
import { Icon } from "./Icon";

export function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: ReactNode;
  children: (id: string) => ReactNode;
}) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children(id)}
      {hint ? <p className="field-hint">{hint}</p> : null}
    </div>
  );
}

export function SecretInput({
  id,
  value,
  onChange,
  autoComplete,
  required,
  placeholder,
  minLength,
  mono,
}: {
  id: string;
  value: string;
  onChange: (value: string) => void;
  autoComplete: string;
  required?: boolean;
  placeholder?: string;
  minLength?: number;
  mono?: boolean;
}) {
  const [shown, setShown] = useState(false);
  return (
    <div className="secret-input">
      <input
        id={id}
        className={mono ? "mono" : undefined}
        type={shown ? "text" : "password"}
        value={value}
        autoComplete={autoComplete}
        required={required}
        minLength={minLength}
        placeholder={placeholder}
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
        onChange={(event) => onChange(event.target.value)}
      />
      <button
        type="button"
        className="icon-btn"
        aria-label={shown ? "Hide password" : "Show password"}
        aria-pressed={shown}
        onClick={() => setShown((value) => !value)}
      >
        <Icon name={shown ? "eyeOff" : "eye"} />
      </button>
    </div>
  );
}

export function StrengthMeter({ password }: { password: string }) {
  const { score, label, bits } = estimateStrength(password);
  if (!password) return <div className="strength" aria-hidden="true" />;
  return (
    <div className={`strength strength-${score}`} role="status" aria-live="polite">
      <div className="strength-bars" aria-hidden="true">
        {[0, 1, 2, 3].map((index) => (
          <span key={index} className={index < Math.max(1, score) ? "on" : ""} />
        ))}
      </div>
      <span className="strength-label">
        {label}
        <span className="muted"> · about {bits} bits</span>
      </span>
    </div>
  );
}

export function KdfSelect({
  value,
  onChange,
}: {
  value: KdfChoice;
  onChange: (value: KdfChoice) => void;
}) {
  const options: { id: KdfChoice; title: string; detail: string }[] = [
    { id: "standard", title: "Standard", detail: "64 MiB, 3 passes. Slower to open, harder to guess." },
    { id: "light", title: "Light", detail: "19 MiB, 2 passes. The lowest setting HexVault accepts." },
  ];
  return (
    <fieldset className="choice-group">
      <legend>Key stretching</legend>
      <div className="choices">
        {options.map((option) => (
          <label key={option.id} className={value === option.id ? "choice selected" : "choice"}>
            <input
              type="radio"
              name="kdf"
              value={option.id}
              checked={value === option.id}
              onChange={() => onChange(option.id)}
            />
            <span className="choice-title">{option.title}</span>
            <span className="choice-detail">{option.detail}</span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}

export function Banner({ kind, children }: { kind: "error" | "info"; children: ReactNode }) {
  return (
    <div className={`banner banner-${kind}`} role={kind === "error" ? "alert" : "note"}>
      <Icon name={kind === "error" ? "alert" : "shield"} />
      <div>{children}</div>
    </div>
  );
}
