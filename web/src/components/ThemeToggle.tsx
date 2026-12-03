import { useState } from "react";
import { currentTheme, setTheme } from "../lib/theme";
import type { Theme } from "../lib/theme";
import { Icon } from "./Icon";

export function ThemeToggle() {
  const [theme, setCurrent] = useState<Theme>(currentTheme());
  const next: Theme = theme === "dark" ? "light" : "dark";
  return (
    <button
      type="button"
      className="icon-btn"
      aria-label={`Switch to ${next} theme`}
      title={`Switch to ${next} theme`}
      onClick={() => {
        setTheme(next);
        setCurrent(next);
      }}
    >
      <Icon name={theme === "dark" ? "sun" : "moon"} />
    </button>
  );
}
