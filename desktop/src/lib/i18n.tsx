import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { languageNames, resolveLanguage, translate, type Language, type Message } from "./messages";

type Preference = Language | "system";
const storageKey = "encshield.language";

function readPreference(): Preference {
  try {
    const saved = localStorage.getItem(storageKey);
    if (saved && Object.hasOwn(languageNames, saved)) return saved as Language;
  } catch {
    // The preference remains available for this session if storage is blocked.
  }
  return "system";
}

function systemLanguage(): Language {
  return resolveLanguage(navigator.languages.length ? navigator.languages : [navigator.language]);
}

const LanguageContext = createContext({
  language: "en" as Language,
  preference: "system" as Preference,
  setPreference: (_value: Preference) => {},
});

export function LanguageProvider({ children }: { children: ReactNode }) {
  const [preference, setPreference] = useState(readPreference);
  const [system, setSystem] = useState(systemLanguage);
  const language = preference === "system" ? system : preference;

  useEffect(() => {
    const update = () => setSystem(systemLanguage());
    window.addEventListener("languagechange", update);
    return () => window.removeEventListener("languagechange", update);
  }, []);

  useEffect(() => {
    document.documentElement.lang = language;
  }, [language]);

  useEffect(() => {
    try {
      if (preference === "system") localStorage.removeItem(storageKey);
      else localStorage.setItem(storageKey, preference);
    } catch {
      // The selected language still works for this session.
    }
  }, [preference]);

  return <LanguageContext.Provider value={{ language, preference, setPreference }}>{children}</LanguageContext.Provider>;
}

export function useLanguage() {
  const settings = useContext(LanguageContext);
  return {
    ...settings,
    t: (message: Message, values?: Record<string, string | number>) => translate(settings.language, message, values),
  };
}

export function Text({ message, values }: { message: Message; values?: Record<string, string | number> }) {
  const { t } = useLanguage();
  return <>{t(message, values)}</>;
}

export function LanguageSelect() {
  const { preference, setPreference, t } = useLanguage();

  return (
    <label className="flex items-center justify-between gap-2 px-1 text-xs text-base-content/60">
      <span>{t("Language")}</span>
      <select className="select select-xs w-auto min-w-0" value={preference}
        onChange={(event) => setPreference(event.target.value as Preference)}>
        <option value="system">{t("System default")}</option>
        {Object.entries(languageNames).map(([code, name]) => (
          <option key={code} value={code} lang={code}>{name}</option>
        ))}
      </select>
    </label>
  );
}
