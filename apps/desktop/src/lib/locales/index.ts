// The Simplified Chinese dictionary lives in its own module so Vite emits it
// as a separate chunk. English users never download it; Chinese users load it
// once before the first render (or on language switch).

let pending: Promise<Record<string, string>> | null = null;

export async function loadZhCN(): Promise<Record<string, string>> {
  if (!pending) {
    pending = import("./zh-CN").then((module) => module.zhCN);
  }
  return pending;
}
