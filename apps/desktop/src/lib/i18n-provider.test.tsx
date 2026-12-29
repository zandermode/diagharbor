import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { I18nProvider, useI18n } from "./i18n";

function Probe() {
  const { language, setLanguage, t } = useI18n();
  return (
    <div>
      <span data-testid="lang">{language}</span>
      <span data-testid="label">{t("Dashboard")}</span>
      <span data-testid="template">
        {t("{title} · {adapter} · {events} events", { title: "host", adapter: "sosreport", events: 2 })}
      </span>
      <button type="button" onClick={() => setLanguage("zh-CN")}>
        switch-zh
      </button>
      <button type="button" onClick={() => setLanguage("en")}>
        switch-en
      </button>
    </div>
  );
}

describe("I18nProvider language switching", () => {
  beforeEach(() => {
    window.localStorage.setItem("diagharbor.language", "en");
  });

  afterEach(() => {
    cleanup();
    window.localStorage.clear();
  });

  it("switches between English and Simplified Chinese and persists the choice", async () => {
    render(
      <I18nProvider>
        <Probe />
      </I18nProvider>,
    );

    expect(screen.getByTestId("lang").textContent).toBe("en");
    expect(screen.getByTestId("label").textContent).toBe("Dashboard");
    expect(screen.getByTestId("template").textContent).toBe("host · sosreport · 2 events");

    fireEvent.click(screen.getByRole("button", { name: "switch-zh" }));

    await waitFor(() => expect(screen.getByTestId("lang").textContent).toBe("zh-CN"));
    expect(screen.getByTestId("label").textContent).toBe("仪表盘");
    expect(screen.getByTestId("template").textContent).toBe("host · sosreport · 2 个事件");
    expect(window.localStorage.getItem("diagharbor.language")).toBe("zh-CN");
    await waitFor(() => expect(document.documentElement.lang).toBe("zh-CN"));

    fireEvent.click(screen.getByRole("button", { name: "switch-en" }));

    await waitFor(() => expect(screen.getByTestId("lang").textContent).toBe("en"));
    expect(screen.getByTestId("label").textContent).toBe("Dashboard");
    expect(window.localStorage.getItem("diagharbor.language")).toBe("en");
    await waitFor(() => expect(document.documentElement.lang).toBe("en"));
  });
});
