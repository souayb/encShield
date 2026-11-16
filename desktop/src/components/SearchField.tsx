import { useEffect, useRef } from "react";

/**
 * Filter box for a table page. Ctrl+F (Cmd+F on macOS) focuses and selects it
 * on whichever page is showing, and Escape clears it.
 */
export default function SearchField({
  value,
  onChange,
  placeholder,
}: {
  value: string;
  onChange: (next: string) => void;
  placeholder: string;
}) {
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (!(e.ctrlKey || e.metaKey) || e.altKey || e.key.toLowerCase() !== "f") return;
      const el = input.current;
      // Every visited tab stays mounted; only the one on screen has a layout box.
      if (!el || el.offsetParent === null) return;
      e.preventDefault();
      el.focus();
      el.select();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  return (
    <input
      ref={input}
      className="search"
      type="search"
      placeholder={placeholder}
      aria-label={placeholder}
      title={`${placeholder} (Ctrl+F)`}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      onKeyDown={(e) => {
        if (e.key === "Escape" && value) {
          e.preventDefault();
          onChange("");
        }
      }}
    />
  );
}

/** Shown in place of a table when the filter, not the data, is why nothing is listed. */
export function SearchEmptyNotice({ onClear }: { onClear: () => void }) {
  return (
    <p className="muted">
      No entries match your current search filter.{" "}
      <button className="link" onClick={onClear}>
        Clear filter
      </button>
    </p>
  );
}
