import { beforeAll, describe, expect, it } from "vitest";
import { preloadLanguage, translate } from "./i18n";

beforeAll(async () => {
  await preloadLanguage("zh-CN");
});

describe("translate", () => {
  it("returns the English source string unchanged for en", () => {
    expect(translate("en", "Dashboard")).toBe("Dashboard");
    expect(translate("en", "{title} · {adapter} · {events} events", { title: "host", adapter: "sosreport", events: 3 })).toBe(
      "host · sosreport · 3 events",
    );
  });

  it("translates known keys to Simplified Chinese", () => {
    expect(translate("zh-CN", "Dashboard")).toBe("仪表盘");
    expect(translate("zh-CN", "Local only")).toBe("仅限本地");
  });

  it("interpolates variables into translated templates", () => {
    expect(translate("zh-CN", "{title} · {adapter} · {events} events", { title: "host", adapter: "sosreport", events: 3 })).toBe(
      "host · sosreport · 3 个事件",
    );
  });

  it("falls back to the key when a translation is missing", () => {
    expect(translate("zh-CN", "Some untranslated backend string")).toBe("Some untranslated backend string");
  });

  it("leaves unknown placeholders untouched", () => {
    expect(translate("zh-CN", "{count} files", {})).toBe("{count} 个文件");
  });
});
