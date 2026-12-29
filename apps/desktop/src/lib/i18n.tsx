import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { setBackendLanguage } from "./api";
import { setFormatTranslator } from "./format";
import { loadZhCN } from "./locales";

export type Language = "en" | "zh-CN";

export const LANGUAGES: Array<{ id: Language; label: string }> = [
  { id: "en", label: "English" },
  { id: "zh-CN", label: "简体中文" },
];

export type Translate = (key: string, vars?: Record<string, string | number>) => string;

const STORAGE_KEY = "diagharbor.language";

let zhCatalog: Record<string, string> | null = null;

function interpolate(template: string, vars?: Record<string, string | number>): string {
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) => (name in vars ? String(vars[name]) : match));
}

/**
 * Load the dictionary for a language before it is displayed. English needs no
 * dictionary; Simplified Chinese is fetched as a separate chunk once and
 * cached for the lifetime of the window.
 */
export async function preloadLanguage(language: Language): Promise<void> {
  if (language !== "zh-CN" || zhCatalog) return;
  zhCatalog = await loadZhCN();
}

/** Whether the Chinese dictionary is already in memory (used by tests). */
export function isLanguageLoaded(language: Language): boolean {
  return language === "en" || zhCatalog !== null;
}

/** Translate an English source string into the selected language. */
export function translate(language: Language, key: string, vars?: Record<string, string | number>): string {
  const template = language === "zh-CN" ? (zhCatalog?.[key] ?? key) : key;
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

/** Language chosen on first launch: stored preference, then system locale. */
export function detectInitialLanguage(): Language {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "zh-CN" || saved === "en") return saved;
    if (typeof navigator !== "undefined" && navigator.language.toLowerCase().startsWith("zh")) return "zh-CN";
  } catch {
    // localStorage may be unavailable (tests, privacy mode); fall back to English.
  }
  return "en";
}

function syncBackendLanguage(language: Language): void {
  try {
    // In plain-browser dev/tests there is no Tauri bridge; ignore that case.
    void Promise.resolve(setBackendLanguage(language)).catch(() => undefined);
  } catch {
    // ignore environments without Tauri IPC
  }
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [language, setLanguageState] = useState<Language>(detectInitialLanguage);
  const [catalogVersion, setCatalogVersion] = useState(0);

  // If the provider mounts with a Chinese preference before the dictionary was
  // preloaded (for example in tests), load it and re-render once available.
  useEffect(() => {
    if (language === "zh-CN" && !zhCatalog) {
      let cancelled = false;
      void preloadLanguage("zh-CN")
        .then(() => {
          if (!cancelled) setCatalogVersion((v) => v + 1);
        })
        .catch(() => undefined);
      return () => {
        cancelled = true;
      };
    }
    return undefined;
  }, [language]);

  const setLanguage = useCallback((next: Language) => {
    void preloadLanguage(next)
      .catch(() => undefined)
      .then(() => {
        setLanguageState(next);
        setCatalogVersion((v) => v + 1);
        syncBackendLanguage(next);
        try {
          window.localStorage.setItem(STORAGE_KEY, next);
        } catch {
          // Persisting the preference is best-effort.
        }
      });
  }, []);

  useEffect(() => {
    document.documentElement.lang = language;
    syncBackendLanguage(language);
  }, [language]);

  const value = useMemo<I18nValue>(() => {
    // Referencing catalogVersion re-creates `t` after the Chinese chunk loads.
    void catalogVersion;
    const t: Translate = (key, vars) => translate(language, key, vars);
    // Keep non-React formatters (e.g. timeAgo) in sync before children render.
    setFormatTranslator(t);
    return { language, setLanguage, t };
  }, [language, setLanguage, catalogVersion]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  return useContext(I18nContext);
}
