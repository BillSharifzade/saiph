// Pages cannot talk to the extension, so this stands between them.
document.addEventListener("saiph-report", (event) => {
  try {
    chrome.runtime.sendMessage({ report: event.detail }).catch(() => {});
  } catch {
    // The extension was updated. Reloading the page connects it again.
  }
});

const refusals = new Map();
document.addEventListener("saiph-question", async (event) => {
  const { id, question } = JSON.parse(event.detail);
  let answer = { allowed: true };
  try {
    answer = (await chrome.runtime.sendMessage({ question })) ?? answer;
  } catch {}
  if (answer.message) refusals.set(id, answer.message);
  const detail = JSON.stringify({ id, ...answer });
  document.dispatchEvent(new CustomEvent("saiph-answer", { detail }));
});

// Services show an error of their own at best, so say what happened.
document.addEventListener("saiph-refused", (event) => {
  const message = refusals.get(event.detail);
  if (!message) return;
  refusals.clear();
  const host = document.createElement("div");
  host.popover = "manual";
  const root = host.attachShadow({ mode: "closed" });
  const style = new CSSStyleSheet();
  style.replaceSync(`
    :host { all: initial; position: fixed; inset: 24px 24px auto auto; margin: 0; border: 0;
      padding: 16px; max-width: 360px; box-sizing: border-box; border-radius: 10px;
      background: #1c1f26; color: #f4f5f7; font: 15px/1.45 system-ui, sans-serif;
      box-shadow: 0 8px 30px rgb(0 0 0 / .35); }
    p { margin: 0 0 12px; }
    button { font: inherit; font-weight: 600; min-height: 40px; padding: 0 16px; border: 0;
      border-radius: 6px; background: #f4f5f7; color: #1c1f26; cursor: pointer; }
    button:focus-visible { outline: 3px solid #8ab4ff; outline-offset: 2px; }`);
  root.adoptedStyleSheets = [style];
  const text = document.createElement("p");
  text.setAttribute("role", "alert");
  const close = document.createElement("button");
  close.textContent = "OK";
  close.addEventListener("click", () => host.remove());
  root.append(text, close);
  document.documentElement.append(host);
  host.showPopover();
  text.textContent = message;
});
