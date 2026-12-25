// Runs inside the pages of AI services, ahead of their own code. Copies the
// requests that the catalog asks for, and their answers, to the agent. It
// changes nothing, except that messages wait for the agent's word first if
// the policy blocks passwords and keys.
(() => {
  const { limit, watch, ask } = SETTINGS;
  const PATIENCE = 3000;
  const expression = (text) => {
    try {
      return new RegExp(text);
    } catch {
      return /^/; // The agent checks again.
    }
  };
  const rules = watch.map((w) => ({ ...w, paths: w.paths.map(expression) }));
  const matches = (pattern, host) =>
    pattern.startsWith("*") ? host.endsWith(pattern.slice(1)) : host === pattern;
  const wanted = (method, url) =>
    rules.some(
      (r) =>
        r.hosts.some((h) => matches(h, url.hostname)) &&
        r.methods.includes(method) &&
        (!r.paths.length || r.paths.some((p) => p.test(url.pathname))),
    );
  const address = (url) => new URL(url, document.baseURI);

  // Kept from before the page could replace them.
  const { stringify } = JSON;
  const tell = document.dispatchEvent.bind(document);
  const send = (report) => tell(new CustomEvent("saiph-report", { detail: stringify(report) }));

  const base64 = (parts) => {
    let text = "";
    for (const part of parts)
      for (let i = 0; i < part.length; i += 8192)
        text += String.fromCharCode.apply(null, part.subarray(i, i + 8192));
    return btoa(text);
  };

  /** A body as far as it has arrived. */
  const copyOf = (body) => {
    const copy = { parts: [], size: 0, whole: !body };
    copy.done = (async () => {
      if (!body) return;
      const reader = body.getReader();
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (copy.size + value.length > limit) {
            reader.cancel().catch(() => {});
            return;
          }
          copy.parts.push(value);
          copy.size += value.length;
        }
        copy.whole = true;
      } catch {
        // The page stopped listening. What was said until then counts.
      }
    })();
    return copy;
  };

  /** Exchanges under way, which leaving the page would cut short. */
  const open = new Set();
  addEventListener("pagehide", () => open.forEach((finish) => finish()));

  /** `answer` resolves to `{ status, type, body }`. */
  const follow = async (request, answer) => {
    const started = Date.now();
    const asked = copyOf(request.body);
    let status = 0;
    let type = "";
    let told = copyOf(null);
    told.whole = false;
    const finish = () => {
      if (!open.delete(finish)) return;
      send({
        url: request.url,
        method: request.method,
        headers: Object.fromEntries(request.headers),
        ago: Date.now() - started,
        request: base64(asked.parts),
        request_whole: asked.whole,
        status,
        response_type: type,
        response: base64(told.parts),
        response_whole: told.whole,
      });
    };
    open.add(finish);
    try {
      const { body, ...head } = await answer;
      ({ status, type } = head);
      told = copyOf(body);
      await Promise.all([asked.done, told.done]);
    } catch {
      await asked.done;
    }
    finish();
  };

  const waiting = new Map();
  document.addEventListener("saiph-answer", (event) => {
    const { id, ...answer } = JSON.parse(event.detail);
    waiting.get(id)?.(answer);
  });

  /** The refusal, if there is one. Without a clear answer in time, there is none. */
  const refusal = async ({ url, method, headers }, body) => {
    if (!ask) return null;
    const late = new Promise((resolve) => setTimeout(resolve, PATIENCE, null));
    const id = crypto.randomUUID();
    const answer = async () => {
      const asked = copyOf(body);
      await asked.done;
      if (!asked.whole || !asked.size) return null;
      const heard = new Promise((resolve) => waiting.set(id, resolve));
      const question = stringify({
        url,
        method,
        headers: Object.fromEntries(headers),
        request: base64(asked.parts),
      });
      tell(new CustomEvent("saiph-question", { detail: stringify({ id, question }) }));
      return heard;
    };
    try {
      const said = await Promise.race([answer(), late]);
      if (said?.allowed !== false) return null;
      tell(new CustomEvent("saiph-refused", { detail: id }));
      return said;
    } catch {
      return null;
    } finally {
      waiting.delete(id);
    }
  };

  const realFetch = window.fetch;
  window.fetch = function fetch(input, init) {
    let copy;
    try {
      const given = input instanceof Request ? input : null;
      const method = (init?.method ?? given?.method ?? "GET").toUpperCase();
      if (wanted(method, address(given ? given.url : input))) {
        const stream = init?.body instanceof ReadableStream;
        copy = new Request(given ? given.clone() : input, stream ? { ...init, body: "" } : init);
      }
    } catch {
      // Whatever is wrong with these arguments, the page will hear it below.
    }
    if (!copy) return realFetch.apply(this, arguments);
    const go = () => {
      const answer = realFetch.apply(this, arguments);
      // Asked for first, so that the copy is made before the page reads.
      const seen = answer.then((r) => ({
        status: r.status,
        type: r.headers.get("content-type") ?? "",
        body: r.clone().body,
      }));
      follow(copy, seen);
      return answer;
    };
    if (!ask) return go();
    return refusal(copy, copy.clone().body).then((no) => {
      if (!no) return go();
      const headers = { "content-type": "application/json" };
      return new Response(no.body, { status: no.status, headers });
    });
  };

  const xhr = XMLHttpRequest.prototype;
  const { open: realOpen, setRequestHeader: realHeader, send: realSendXhr, abort: realAbort } = xhr;
  const notes = new WeakMap();
  xhr.open = function open(method, url, later = true) {
    try {
      const at = address(url);
      method = String(method).toUpperCase();
      if (wanted(method, at)) notes.set(this, { url: at, method, headers: [], later });
      else notes.delete(this);
    } catch {}
    return realOpen.apply(this, arguments);
  };
  xhr.setRequestHeader = function setRequestHeader(name, value) {
    notes.get(this)?.headers.push([name, value]);
    return realHeader.apply(this, arguments);
  };
  xhr.abort = function abort() {
    notes.delete(this);
    return realAbort.apply(this, arguments);
  };
  xhr.send = function send(body) {
    const note = notes.get(this);
    const go = () => realSendXhr.apply(this, arguments);
    if (!note) return go();
    let copy;
    try {
      const { url, method, headers } = note;
      copy = new Request(url, { method, headers, body });
    } catch {
      return go();
    }
    const followed = () => {
      try {
        const answer = new Promise((resolve) => {
          this.addEventListener("loadend", () => {
            const text = { "": () => this.responseText, text: () => this.responseText };
            const read = text[this.responseType] ?? (() => stringify(this.response));
            const type = this.getResponseHeader("content-type") ?? "";
            resolve({ status: this.status, type, body: new Response(read()).body });
          });
        });
        follow(copy, answer);
      } catch {}
      return go();
    };
    // One that holds up the page cannot wait for an answer.
    if (!ask || !note.later) return followed();
    refusal(copy, copy.clone().body).then((no) => {
      if (notes.get(this) !== note) return; // Given up or used again.
      if (!no) return followed();
      for (const type of ["error", "loadend"]) this.dispatchEvent(new ProgressEvent(type));
    });
  };

  /** Messages wait a moment, so that an answer in many pieces is one report. */
  const sockets = new WeakMap();
  const listen = (socket, url) => {
    const opened = Date.now();
    const id = crypto.randomUUID();
    let messages = [];
    let timer;
    const flush = (closed) => {
      clearTimeout(timer);
      timer = undefined;
      if (messages.length || closed)
        send({ url, socket: id, ago: Date.now() - opened, messages, closed });
      messages = [];
    };
    const note = (sent, text) => {
      if (typeof text !== "string" || text.length > limit) return;
      messages.push({ sent, text });
      timer ??= setTimeout(flush, 2000, false);
    };
    sockets.set(socket, { note, url, last: Promise.resolve() });
    socket.addEventListener("message", (e) => note(false, e.data));
    socket.addEventListener("close", () => flush(true));
    addEventListener("pagehide", () => flush(false));
  };
  const RealSocket = window.WebSocket;
  const realSend = RealSocket.prototype.send;
  RealSocket.prototype.send = function send(data) {
    const known = sockets.get(this);
    const go = () => {
      known?.note(true, data);
      return realSend.apply(this, arguments);
    };
    if (!known || !ask || typeof data !== "string" || this.readyState !== RealSocket.OPEN)
      return go();
    // One after another, or messages would overtake each other.
    known.last = known.last.then(async () => {
      const body = new Response(data).body;
      const no = await refusal({ url: known.url, method: "WEBSOCKET", headers: [] }, body);
      if (no) this.close();
      else if (this.readyState === RealSocket.OPEN) go();
    });
  };
  window.WebSocket = new Proxy(RealSocket, {
    construct(target, args, newTarget) {
      const socket = Reflect.construct(target, args, newTarget);
      try {
        const url = address(socket.url);
        if (wanted("WEBSOCKET", url)) listen(socket, url.href);
      } catch {}
      return socket;
    },
  });
  RealSocket.prototype.constructor = window.WebSocket;
})();
