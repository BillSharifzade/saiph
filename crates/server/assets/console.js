"use strict";

// Charts work without this: every value is also in a label or a table.
const tip = document.createElement("div");
tip.id = "tip";
tip.hidden = true;
document.body.append(tip);

document.addEventListener("pointermove", (event) => {
  const mark = event.target.closest("[data-tip]");
  tip.hidden = !mark;
  if (!mark) return;
  tip.textContent = mark.dataset.tip;
  const { width, height } = tip.getBoundingClientRect();
  tip.style.left = `${Math.min(event.clientX + 12, innerWidth - width - 8)}px`;
  tip.style.top = `${Math.max(event.clientY - height - 12, 8)}px`;
});

// The server knows only UTC; people read their own time.
const formats = {
  datetime: { dateStyle: "medium", timeStyle: "short" },
  date: { dateStyle: "medium" },
  time: { timeStyle: "short" },
};
for (const time of document.querySelectorAll("time[data-local]")) {
  const at = new Date(time.dateTime);
  time.title = `${at.toISOString().slice(0, 16).replace("T", " ")} UTC`;
  time.textContent = at.toLocaleString("en-GB", formats[time.dataset.local]);
}

// The menu is folded only where it would push the page down.
const rail = document.querySelector(".rail");
const menu = rail?.querySelector(".menu");
const fold = (folded) => {
  rail.classList.toggle("folded", folded);
  menu.setAttribute("aria-expanded", String(!folded));
};
if (menu) {
  fold(true);
  menu.addEventListener("click", () => fold(!rail.classList.contains("folded")));
}

for (const input of document.querySelectorAll("[data-fill]")) {
  input.addEventListener("change", async () => {
    const file = input.files[0];
    if (file) document.getElementById(input.dataset.fill).value = await file.text();
  });
}

// On narrow screens a row becomes a list, and each value needs its heading.
for (const table of document.querySelectorAll("table.rows")) {
  const names = [...table.querySelectorAll("thead th")].map((th) => th.textContent.trim());
  for (const row of table.tBodies[0].rows) {
    [...row.cells].forEach((cell, i) => i > 0 && (cell.dataset.label = names[i]));
  }
}

document.addEventListener("keydown", (event) => {
  const typing = event.target.closest("input, textarea, select");
  if (event.key !== "/" || typing || event.ctrlKey || event.metaKey || event.altKey) return;
  const search = document.querySelector("[data-search]");
  if (search) {
    event.preventDefault();
    search.focus();
  }
});

document.addEventListener("click", async (event) => {
  if (event.target.closest("[data-back]")) history.back();
  const copy = event.target.closest("[data-copy]");
  if (!copy) return;
  const text = copy.previousElementSibling;
  try {
    await navigator.clipboard.writeText(text.textContent);
    copy.textContent = "Copied";
  } catch {
    // Browsers allow copying only on secure pages. Select it instead.
    getSelection().selectAllChildren(text);
    copy.textContent = "Press Ctrl+C";
  }
});

// A second click must not repeat an action. The button stays enabled for this
// submission because its own value may be part of the form.
document.addEventListener("submit", (event) => {
  if ("again" in event.target.dataset) return;
  if (event.target.dataset.sent) return event.preventDefault();
  event.target.dataset.sent = "1";
  event.submitter?.setAttribute("aria-busy", "true");
});
addEventListener("pageshow", () => {
  for (const form of document.querySelectorAll("form[data-sent]")) delete form.dataset.sent;
});
