// Pages cannot talk to the extension, so this stands between them.
document.addEventListener("saiph-report", (event) => {
  try {
    chrome.runtime.sendMessage(event.detail).catch(() => {});
  } catch {
    // The extension was updated. Reloading the page connects it again.
  }
});
