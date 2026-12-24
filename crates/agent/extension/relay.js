// Hands reports to the agent on this computer, and to nobody else.
const deliver = async (report) => {
  for (const pause of [0, 1000, 5000, 15000]) {
    await new Promise((resolve) => setTimeout(resolve, pause));
    try {
      await fetch(AGENT, { method: "POST", body: report });
      return;
    } catch {
      // The agent may be restarting.
    }
  }
};
// One after another, because messages of one conversation must stay in order.
let last = Promise.resolve();
chrome.runtime.onMessage.addListener((report, _sender, done) => {
  last = last.then(() => deliver(report)).then(done, done);
  return true; // Keeps this worker alive until the report is delivered.
});
