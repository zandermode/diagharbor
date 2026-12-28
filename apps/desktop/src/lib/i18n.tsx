import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { setFormatTranslator } from "./format";
import { zhCN } from "./locales";

export type Language = "en" | "zh-CN";

export const LANGUAGES: Array<{ id: Language; label: string }> = [
  { id: "en", label: "English" },
  { id: "zh-CN", label: "简体中文" },
];

export type Translate = (key: string, vars?: Record<string, string | number>) => string;

const STORAGE_KEY = "diagharbor.language";

function interpolate(template: string, vars?: Record<string, string | number>): string {
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) => (name in vars ? String(vars[name]) : match));
}

/** Translate an English source string into the selected language. */
export function translate(language: Language, key: string, vars?: Record<string, string | number>): string {
  const template = language === "zh-CN" ? (zhCN[key] ?? key) : key;
  return interpolate(template, vars);
}

interface I18nValue {
  language: Language;
  setLanguage: (language: Language) => void;
  t: Translate;
}

const defaultTranslate: Translate = (key, vars) => interpolate(key, vars);

const I18nContext = createContext<I18nValue>({
  language: "en",
  setLanguage: () => undefined,
  t: defaultTranslate,
});

function initialLanguage(): Language {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "zh-CN" || saved === "en") return saved;
    if (typeof navigator !== "undefined" && navigator.language.toLowerCase().startsWith("zh")) return "zh-CN";
  } catch {
    // localStorage may be unavailable (tests, privacy mode); fall back to English.
  }
  return "en";
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [language, setLanguageState] = useState<Language>(initialLanguage);

  const setLanguage = useCallback((next: Language) => {
    setLanguageState(next);
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // Persisting the preference is best-effort.
    }
  }, []);

  useEffect(() => {
    document.documentElement.lang = language;
  }, [language]);

  const value = useMemo<I18nValue>(() => {
    const t: Translate = (key, vars) => translate(language, key, vars);
    // Keep non-React formatters (e.g. timeAgo) in sync before children render.
    setFormatTranslator(t);
    return { language, setLanguage, t };
  }, [language, setLanguage]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  return useContext(I18nContext);
}
