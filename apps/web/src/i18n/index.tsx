import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { AR, EN, FA } from "./locales-en-fa-ar";
import { RU, ZH } from "./locales-east";
import { DE, ES, FR, TR } from "./locales-eu";
import { LocaleCode, LOCALES, LocaleMeta, Translations } from "./types";

export { LOCALES };
export type { LocaleCode, LocaleMeta, Translations };

const DICTIONARIES: Record<LocaleCode, Translations> = {
  en: EN,
  fa: FA,
  ar: AR,
  tr: TR,
  de: DE,
  fr: FR,
  es: ES,
  ru: RU,
  zh: ZH,
};

function detectInitialLocale(): LocaleCode {
  try {
    const saved = window.localStorage.getItem("nerowire_locale");
    if (saved && saved in DICTIONARIES) {
      return saved as LocaleCode;
    }
    const nav = (navigator.language || "en").slice(0, 2).toLowerCase();
    if (nav in DICTIONARIES) {
      return nav as LocaleCode;
    }
  } catch {
    // ignore storage/navigator restriction
  }
  return "en";
}

interface I18nContextValue {
  locale: LocaleCode;
  meta: LocaleMeta;
  tr: Translations;
  setLocale: (code: LocaleCode) => void;
}

const I18nContext = createContext<I18nContextValue>({
  locale: "en",
  meta: LOCALES[0],
  tr: EN,
  setLocale: () => {},
});

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [locale, setLocaleState] = useState<LocaleCode>(detectInitialLocale);

  const meta = LOCALES.find((l) => l.code === locale) ?? LOCALES[0];
  const tr = DICTIONARIES[locale] ?? EN;

  useEffect(() => {
    document.documentElement.lang = meta.code;
    document.documentElement.dir = meta.dir;
  }, [meta]);

  const setLocale = useCallback((code: LocaleCode) => {
    setLocaleState(code);
    try {
      window.localStorage.setItem("nerowire_locale", code);
    } catch {
      // ignore storage error
    }
  }, []);

  return (
    <I18nContext.Provider value={{ locale, meta, tr, setLocale }}>
      {children}
    </I18nContext.Provider>
  );
};

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}
