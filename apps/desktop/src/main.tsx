import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { detectInitialLanguage, I18nProvider, preloadLanguage } from "./lib/i18n";
import { setBackendLanguage } from "./lib/api";
import "./index.css";

async function bootstrap() {
  const language = detectInitialLanguage();
  // Load the Chinese dictionary chunk before the first render so a zh-CN
  // system never flashes English keys.
  await preloadLanguage(language).catch(() => undefined);
  try {
    await setBackendLanguage(language);
  } catch {
    // Plain-browser dev server has no Tauri bridge; the UI still renders.
  }
  ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
    <React.StrictMode>
      <I18nProvider>
        <App />
      </I18nProvider>
    </React.StrictMode>,
  );
}

void bootstrap();
