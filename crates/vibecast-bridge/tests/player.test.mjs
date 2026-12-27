// Behaviour tests for assets/player.js, run against a fake DOM, WebSocket and
// Shaka Player. `cargo test` runs them through player_js.rs; run them alone with
// `node --test crates/vibecast-bridge/tests/player.test.mjs`.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const SOURCE = readFileSync(new URL("../assets/player.js", import.meta.url), "utf8");
const RECOVERABLE = 1;
const CRITICAL = 2;
const CATEGORY = { NETWORK: 1, MEDIA: 3, MANIFEST: 4, DRM: 6, PLAYER: 7 };
const CODE = { BAD_HTTP_STATUS: 1001, HTTP_ERROR: 1002, TIMEOUT: 1003, LICENSE_REQUEST_FAILED: 6007 };

function named(name, message = name) {
  const error = new Error(message);
  error.name = name;
  return error;
}

class FakeElement extends EventTarget {
  constructor() {
    super();
    this.dataset = {};
    this.children = [];
    this.classList = { add() {}, remove() {}, toggle() {} };
    this.textContent = "";
    this.innerHTML = "";
  }
  get childElementCount() {
    return this.children.length;
  }
  get lastChild() {
    return this.children.at(-1);
  }
  append(...nodes) {
    this.children.push(...nodes);
  }
  appendChild(node) {
    this.children.push(node);
  }
  prepend(node) {
    this.children.unshift(node);
  }
  reportValidity() {
    return true;
  }
  removeChild(node) {
    this.children.splice(this.children.indexOf(node), 1);
  }
  replaceChildren(...nodes) {
    this.children = nodes;
  }
}

// Models the parts of HTMLMediaElement the page relies on: play() stays pending
// until the test settles it, and pause() rejects a pending play().
class FakeVideo extends FakeElement {
  constructor() {
    super();
    Object.assign(this, {
      paused: true,
      ended: false,
      seeking: false,
      readyState: 4,
      currentTime: 0,
      duration: 100,
      volume: 1,
      playbackRate: 1,
      pendingPlays: [],
      autoplayBlocked: false,
    });
    this.isMuted = false;
  }
  get muted() {
    return this.isMuted;
  }
  set muted(value) {
    if (value === this.isMuted) return;
    this.isMuted = value;
    this.emit("volumechange");
  }
  emit(type) {
    setImmediate(() => this.dispatchEvent(new Event(type)));
  }
  play() {
    if (this.autoplayBlocked && !this.muted) {
      return Promise.reject(named("NotAllowedError", "play() not allowed"));
    }
    this.paused = false;
    return new Promise((resolve, reject) => this.pendingPlays.push({ resolve, reject }));
  }
  started() {
    for (const play of this.pendingPlays.splice(0)) play.resolve();
  }
  pause() {
    if (this.paused) return;
    this.paused = true;
    for (const play of this.pendingPlays.splice(0)) play.reject(named("AbortError"));
    this.emit("pause");
  }
  removeAttribute() {}
  load() {
    this.ended = false;
    this.currentTime = 0;
    this.playbackRate = 1;
  }
}

const settle = async () => {
  for (let i = 0; i < 10; i += 1) await new Promise((resolve) => setImmediate(resolve));
};

async function openPage({
  origin = "http://tv.local:8010",
  drm = {},
  screen = {},
  scale = 1,
  outerWidth = 1200,
  innerWidth = 1200,
  storedId = "tab-id",
} = {}) {
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) {
      elements.set(id, id === "video" ? new FakeVideo() : new FakeElement());
    }
    return elements.get(id);
  };
  const page = {
    video: element("video"),
    title: element("title"),
    loads: [],
    sockets: [],
    timeouts: [],
    intervals: [],
    now: 0,
    streamingRetries: 0,
    whileUnloading() {},
    filters: [],
    playerErrors: null,
    live: false,
    abrEnabled: true,
    // Shaka's load() resolves before the first segment has arrived.
    metadataIsLate: false,
    liveEdge: 0,
    element,
  };

  class FakePlayer extends EventTarget {
    static version = "test";
    static isBrowserSupported = () => true;
    static probeSupport = async () => ({ drm });
    constructor() {
      super();
      page.playerErrors = this;
      this.operation = 0;
    }
    async attach() {}
    // Shaka: a newer top-level operation makes the pending load() reject.
    interrupt() {
      this.operation += 1;
      const pending = page.loads.at(-1);
      if (pending) pending.reject({ severity: CRITICAL, category: 7, code: 7000, data: [] });
    }
    load(url, startTime, mimeType) {
      this.interrupt();
      // Attaching a new source resets the element's speed and position.
      page.video.playbackRate = 1;
      page.video.readyState = 0;
      page.video.currentTime = 0;
      page.metadata = () => {
        page.video.readyState = 4;
        page.video.dispatchEvent(new Event("loadedmetadata"));
        // Shaka 4.16.3 `VideoWrapper.setStartTime_` keeps a position other than
        // 0. `PlayheadMover` moves the element again if it is still where it was.
        const origin = page.video.currentTime;
        const target = origin || startTime || page.liveEdge;
        page.video.currentTime = target;
        page.moverTick = () => {
          if (page.video.currentTime === origin) page.video.currentTime = target;
        };
      };
      return new Promise((resolve, reject) =>
        page.loads.push({
          url,
          startTime,
          mimeType,
          reject,
          resolve: () => {
            if (!page.metadataIsLate) page.metadata();
            resolve();
          },
        }),
      );
    }
    async unload() {
      page.whileUnloading();
      this.interrupt();
    }
    retryStreaming() {
      page.streamingRetries += 1;
    }
    isLive() {
      return page.live;
    }
    configure(config) {
      // Shaka merges: a key goes only when it, or its parent, is `undefined`.
      if (config.drm && "servers" in config.drm) {
        const { servers } = config.drm;
        page.drmServers = servers === undefined ? {} : { ...page.drmServers, ...servers };
      }
      if (config.drm && "advanced" in config.drm) {
        const { advanced } = config.drm;
        page.drmAdvanced = advanced === undefined ? {} : { ...page.drmAdvanced, ...advanced };
      }
      if (config.streaming) page.failureCallback = config.streaming.failureCallback;
      if (config.abr) page.abrEnabled = config.abr.enabled;
    }
    getConfiguration() {
      return { abr: { enabled: true } };
    }
    getVariantTracks() {
      return [];
    }
    getTextTracks() {
      return [];
    }
    isTextTrackVisible() {
      return false;
    }
    getNetworkingEngine() {
      return {
        registerRequestFilter: (filter) => page.filters.push(filter),
        registerResponseFilter() {},
      };
    }
  }

  class FakeWebSocket extends EventTarget {
    static OPEN = 1;
    constructor() {
      super();
      this.readyState = 1;
      this.sent = [];
      page.sockets.push(this);
    }
    send(text) {
      this.sent.push(JSON.parse(text));
    }
    close() {}
  }

  const window = {
    location: new URL(origin),
    history: {
      replaceState: (_state, _title, nextUrl) => {
        page.replacedUrl = nextUrl;
      },
    },
    localStorage: {
      getItem: () => storedId,
      setItem: (k, v) => {
        page.storageWrites = page.storageWrites || [];
        page.storageWrites.push([k, v]);
      },
    },
    crypto: {},
    screen,
    devicePixelRatio: scale,
    outerWidth,
    innerWidth,
    isSecureContext: true,
    setTimeout: (callback) => page.timeouts.push(callback),
    setInterval: (callback) => page.intervals.push(callback),
    getComputedStyle: () => ({}),
  };
  vm.runInNewContext(SOURCE, {
    window,
    document: {
      getElementById: element,
      createElement: () => new FakeElement(),
      createTextNode: () => new FakeElement(),
      querySelectorAll: () => [],
    },
    navigator: { userAgent: "test" },
    WebSocket: FakeWebSocket,
    HTMLMediaElement: { HAVE_FUTURE_DATA: 3 },
    shaka: {
      polyfill: { installAll() {} },
      Player: FakePlayer,
      net: { NetworkingEngine: { RequestType: { MANIFEST: 0, SEGMENT: 1, LICENSE: 2 } } },
      util: {
        Error: { Severity: { RECOVERABLE, CRITICAL }, Category: CATEGORY, Code: CODE },
        Uint8ArrayUtils: {
          fromBase64: (text) => new Uint8Array(Buffer.from(text, "base64")),
        },
      },
    },
    URL,
    URLSearchParams,
    setTimeout,
    Date: class extends Date {
      static now = () => page.now;
    },
  });
  await settle();
  page.socket = page.sockets[0];
  page.socket.dispatchEvent(new Event("open"));

  page.receive = (command) => {
    const event = new Event("message");
    event.data = JSON.stringify(command);
    page.socket.dispatchEvent(event);
  };
  page.command = async (command) => {
    page.receive(command);
    await settle();
  };
  page.tick = () => page.intervals.forEach((callback) => callback());
  page.runTimeouts = () => page.timeouts.splice(0).forEach((callback) => callback());
  page.load = (sessionId, urls, media = {}, loadId = 1) =>
    page.command({
      type: "load",
      sessionId,
      loadId,
      media: { streams: urls.map((url) => ({ url, contentType: "application/dash+xml" })), ...media },
    });
  page.reports = (type) => page.socket.sent.filter((frame) => frame.type === type);
  page.states = () =>
    page.reports("state").map((frame) => [frame.sessionId, frame.playerState, frame.idleReason ?? null]);
  page.playing = async (sessionId, url = "https://cdn.example/a.mpd") => {
    await page.load(sessionId, [url]);
    page.loads.at(-1).resolve();
    await settle();
    page.video.started();
    await settle();
  };
  page.shakaError = async (detail) => {
    const event = new Event("error");
    event.detail = detail;
    page.playerErrors.dispatchEvent(event);
    await settle();
  };
  return page;
}

test("registers only the DRM systems the browser supports", async () => {
  const page = await openPage({
    drm: { "com.widevine.alpha": null, "org.w3.clearkey": { persistentState: false } },
  });
  const [register] = page.reports("register");
  assert.deepEqual(register.player.capabilities.drm, [{ system: "org.w3.clearkey" }]);
});

test("registers the screen in physical landscape pixels", async () => {
  for (const [width, height, scale, expected, innerWidth] of [
    [1920, 1080, 1, [1920, 1080]],
    [1536, 864, 1.25, [1920, 1080]],
    [1920, 1080, 2, [3840, 2160]],
    [411, 914, 2.625, [2399, 1080]],
    [1366, 768, 1, [1366, 768]],
    // Chrome at 90% page zoom.
    [1920, 1080, 0.9, [1920, 1080], 1320],
    // Chrome at 80% page zoom on a 2560x1440 panel scaled to 150%.
    [1707, 960, 1.2, [2560, 1440], 1490],
  ]) {
    const page = await openPage({ screen: { width, height }, scale, innerWidth });
    const { maxResolution } = page.reports("register")[0].player.capabilities;
    assert.deepEqual([maxResolution.width, maxResolution.height], expected);
  }
});

test("bridge proxy URLs are rebased onto the page origin, other URLs are not", async () => {
  const page = await openPage({ origin: "http://192.168.1.10:8010" });
  await page.command({
    type: "load",
    sessionId: "s1",
    media: {
      streams: [
        {
          url: "http://127.0.0.1:8010/manifest/s1-1/m0.mpd?v=1",
          contentType: "application/dash+xml",
          drm: {
            system: "com.widevine.alpha",
            licenseUrl: "http://127.0.0.1:8010/license/s1-1?route=r0",
          },
        },
        { url: "https://cdn.example/media/other/b0", contentType: "video/mp4" },
        {
          url: "https://cdn.example/media/0123456789abcdef0123456789abcdef/v.mp4",
          contentType: "video/mp4",
        },
        {
          url: "http://127.0.0.1:8010/media/0123456789abcdef0123456789abcdef/b0?v=1",
          contentType: "audio/ogg",
        },
      ],
    },
  });
  assert.equal(page.loads[0].url, "http://192.168.1.10:8010/manifest/s1-1/m0.mpd?v=1");
  assert.equal(
    page.drmServers["com.widevine.alpha"],
    "http://192.168.1.10:8010/license/s1-1?route=r0",
  );
  page.loads[0].reject({ severity: CRITICAL, category: 4, code: 4000, data: [] });
  await settle();
  assert.equal(page.loads[1].url, "https://cdn.example/media/other/b0");
  page.loads[1].reject({ severity: CRITICAL, category: 4, code: 4000, data: [] });
  await settle();
  const token = "0123456789abcdef0123456789abcdef";
  assert.equal(page.loads[2].url, `https://cdn.example/media/${token}/v.mp4`);
  page.loads[2].reject({ severity: CRITICAL, category: 4, code: 4000, data: [] });
  await settle();
  assert.equal(page.loads[3].url, `http://192.168.1.10:8010/media/${token}/b0?v=1`);
});

test("a stream does not keep the license servers of earlier streams", async () => {
  const page = await openPage();
  const drm = (system) => ({ system, licenseUrl: `https://lic.example/${system}` });
  const load = (streamDrm) =>
    page.command({
      type: "load",
      sessionId: "s1",
      media: { streams: [{ url: "https://a/x", drm: streamDrm }] },
    });
  await load(drm("com.widevine.alpha"));
  await load(drm("org.w3.clearkey"));
  assert.deepEqual(Object.keys(page.drmServers), ["org.w3.clearkey"]);
  await load(undefined);
  assert.deepEqual(page.drmServers, {});
});

test("an idle page keeps writing to its socket, so a dead connection fails", async () => {
  const page = await openPage();
  page.tick();
  assert.equal(page.reports("ping").length, 1);
});

test("a stream's headers go out on its segment requests, except User-Agent", async () => {
  const page = await openPage();
  await page.command({
    type: "load",
    sessionId: "s1",
    media: { streams: [{ url: "https://a/x", headers: { "X-Token": "t", "User-Agent": "ua" } }] },
  });
  const request = { uris: ["https://a/seg"], headers: { Range: "bytes=0-1" } };
  page.filters[0](1, request);
  assert.deepEqual(request.headers, { Range: "bytes=0-1", "X-Token": "t" });
});

test("a load superseded in the same session neither fails nor continues", async () => {
  const page = await openPage();
  await page.load("s1", ["https://a/1", "https://a/2"]);
  await page.load("s1", ["https://b/1"]);
  assert.deepEqual(
    page.loads.map((load) => load.url),
    ["https://a/1", "https://b/1"],
  );
  page.loads[1].resolve();
  await settle();
  page.video.started();
  await settle();
  assert.deepEqual(page.reports("error"), []);
  assert.deepEqual(page.states().at(-1), ["s1", "PLAYING", null]);
});

test("a load that interrupts a play() still buffering does not wait for it", async () => {
  const page = await openPage();
  await page.load("s1", ["https://a/1"]);
  page.loads[0].resolve();
  await settle();
  await page.load("s1", ["https://b/1"]);
  assert.equal(page.loads.at(-1).url, "https://b/1");
  assert.deepEqual(page.reports("error"), []);
});

test("stop during a load prevents the next candidate and playback", async () => {
  const page = await openPage();
  await page.load("s1", ["https://a/1", "https://a/2"]);
  await page.command({ type: "stop", sessionId: "s1" });
  assert.equal(page.loads.length, 1);
  assert.equal(page.video.paused, true);
  assert.deepEqual(page.reports("error"), []);
  assert.deepEqual(page.states().at(-1), ["s1", "IDLE", "CANCELLED"]);
});

test("a load right after stop in the same session survives the stop", async () => {
  const page = await openPage();
  await page.playing("s1");
  const before = page.states().length;
  void page.command({ type: "stop", sessionId: "s1" });
  await page.load("s1", ["https://b/1"]);
  page.loads.at(-1).resolve();
  await settle();
  page.video.started();
  await settle();
  const states = page.states().slice(before);
  assert.ok(!states.some(([, state]) => state === "IDLE"), JSON.stringify(states));
  assert.deepEqual(states.at(-1), ["s1", "PLAYING", null]);
  await page.command({ type: "pause", sessionId: "s1" });
  assert.deepEqual(page.states().at(-1), ["s1", "PAUSED", null]);
});

test("switching sessions reports the previous one interrupted", async () => {
  const page = await openPage();
  await page.playing("s1");
  await page.load("s2", ["https://b/1"]);
  assert.deepEqual(page.states().slice(-2), [
    ["s1", "IDLE", "INTERRUPTED"],
    ["s2", "BUFFERING", null],
  ]);
});

test("reports name the load they are about", async () => {
  const page = await openPage();
  const reported = () =>
    page.reports("state").map((frame) => [frame.sessionId, frame.loadId, frame.playerState]);
  await page.load("s1", ["https://a/1"], {}, 1);
  await page.load("s1", ["https://a/2"], {}, 2);
  page.loads.at(-1).reject({ severity: CRITICAL, category: 1, code: 1001, data: [] });
  await settle();
  assert.deepEqual(
    page.reports("error").map((frame) => frame.loadId),
    [2],
  );
  await page.load("s2", ["https://b/1"], {}, 1);
  assert.deepEqual(reported().slice(-2), [
    ["s1", 2, "IDLE"],
    ["s2", 1, "BUFFERING"],
  ]);
  await page.command({ type: "stop", sessionId: "s2" });
  assert.deepEqual(reported().at(-1), ["s2", 1, "IDLE"]);
});

test("the state timer is silent while loading, after a failure, and for stale media", async () => {
  const page = await openPage();
  await page.playing("s1");
  page.video.ended = true;
  await page.load("s1", ["https://b/1"]);
  page.tick();
  assert.deepEqual(page.states().at(-1), ["s1", "BUFFERING", null]);

  page.loads.at(-1).reject({ severity: CRITICAL, category: 1, code: 1001, data: [] });
  await settle();
  const reported = page.states().length;
  page.tick();
  assert.equal(page.reports("error").length, 1);
  assert.equal(page.reports("error")[0].code, "PLAYBACK_LOAD_FAILED");
  assert.equal(page.states().length, reported);
});

test("a live load without a position starts at the live edge", async () => {
  const page = await openPage();
  await page.load("s1", ["https://a/1"], { streamType: "LIVE", startTime: 0 });
  assert.equal(page.loads.at(-1).startTime, null);
  await page.load("s1", ["https://a/1"], { streamType: "LIVE", startTime: 30 });
  assert.equal(page.loads.at(-1).startTime, 30);
  await page.load("s1", ["https://a/1"], { streamType: "BUFFERED", startTime: 0 });
  assert.equal(page.loads.at(-1).startTime, 0);
});

test("a live stream's placeholder duration is not reported", async () => {
  const page = await openPage();
  page.video.duration = 2 ** 32;
  page.live = true;
  await page.playing("s1");
  assert.ok(!("duration" in page.reports("state").at(-1)));
});

test("reports during a load describe the new item, not the previous one", async () => {
  const page = await openPage();
  await page.playing("s1");
  page.video.currentTime = 95;
  await page.load("s1", ["https://b/1"], { startTime: 12 });
  const buffering = page.reports("state").at(-1);
  assert.equal(buffering.playerState, "BUFFERING");
  assert.equal(buffering.currentTime, 12);
  assert.ok(!("duration" in buffering));
  await page.command({ type: "pause", sessionId: "s1" });
  assert.equal(page.reports("state").at(-1).currentTime, 12);
});

// The state and position of each report since the last load.
const positions = (page) => {
  const reports = page.reports("state");
  const load = reports.findLastIndex((report, i) => i === 0 || report.loadId !== reports[i - 1].loadId);
  return reports.slice(load).map((report) => report.playerState + "@" + report.currentTime);
};

// Loads an item over one that plays, up to where Shaka's load() has resolved but
// the element has no metadata.
async function openWithoutMetadata(media) {
  const page = await openPage();
  await page.playing("s1");
  page.video.currentTime = 95;
  page.metadataIsLate = true;
  await page.load("s1", ["https://b/1"], media, 2);
  page.loads.at(-1).resolve();
  await settle();
  return page;
}

const finishSeek = async (page) => {
  page.video.emit("seeked");
  await settle();
};

test("an item is reported at its start until the element has its position", async () => {
  const paused = await openWithoutMetadata({ startTime: 60, autoplay: false });
  paused.tick();
  assert.deepEqual(positions(paused), ["BUFFERING@60", "PAUSED@60"]);
  assert.ok(paused.reports("state").slice(-2).every((report) => !("duration" in report)));
  paused.metadata();
  await finishSeek(paused);
  assert.deepEqual(positions(paused).at(-1), "PAUSED@60");
  assert.equal(paused.reports("state").at(-1).duration, 100);

  const playing = await openWithoutMetadata({ startTime: 60 });
  playing.video.emit("waiting");
  await settle();
  playing.tick();
  assert.deepEqual(new Set(positions(playing)), new Set(["BUFFERING@60"]));
});

for (const [when, seek] of [
  ["while Shaka loads", async (page, position) => {
    await page.load("s1", ["https://b/1"], { startTime: 60, autoplay: false }, 3);
    await page.command({ type: "seek", sessionId: "s1", position });
    page.loads.at(-1).resolve();
    await settle();
  }],
  ["before the element has metadata", async (page, position) => {
    await page.command({ type: "seek", sessionId: "s1", position: 30 });
    assert.equal(positions(page).at(-1), "PAUSED@30");
    await page.command({ type: "seek", sessionId: "s1", position });
  }],
]) {
  test("a seek " + when + " is reported and wins over the start", async () => {
    for (const position of [0, 42]) {
      const page = await openWithoutMetadata({ startTime: 60, autoplay: false });
      await seek(page, position);
      page.tick();
      assert.equal(positions(page).at(-1), "PAUSED@" + position);
      page.metadata();
      page.moverTick();
      await finishSeek(page);
      assert.ok(Math.abs(page.video.currentTime - position) < 0.01, page.video.currentTime);
      assert.ok(Math.abs(page.reports("state").at(-1).currentTime - position) < 0.01);
      // The player applies it once.
      page.video.currentTime = 80;
      page.video.dispatchEvent(new Event("loadedmetadata"));
      assert.equal(page.video.currentTime, 80);
    }
  });
}

test("a seek while Shaka loads is reported at once", async () => {
  const page = await openPage();
  await page.load("s1", ["https://b/1"], { startTime: 60 });
  await page.command({ type: "seek", sessionId: "s1", position: 10 });
  assert.deepEqual(positions(page), ["BUFFERING@60", "BUFFERING@10"]);
});

test("a seek before the metadata of an item that starts playing takes effect", async () => {
  const page = await openWithoutMetadata({ startTime: 60 });
  await page.command({ type: "seek", sessionId: "s1", position: 0 });
  page.metadata();
  page.moverTick();
  page.video.started();
  await settle();
  const last = page.reports("state").at(-1);
  assert.equal(last.playerState, "PLAYING");
  assert.ok(last.currentTime < 0.01, last.currentTime);
});

test("a seek to 0 just after the metadata is not undone", async () => {
  const page = await openWithoutMetadata({ startTime: 60, autoplay: false });
  page.metadata();
  await page.command({ type: "seek", sessionId: "s1", position: 0 });
  page.moverTick();
  assert.ok(page.video.currentTime < 0.01, page.video.currentTime);
});

test("a live stream without a start position is left at the live edge", async () => {
  for (const [startTime, expected] of [[0, 3600], [undefined, 3600], [30, 30]]) {
    const page = await openWithoutMetadata({ streamType: "LIVE", startTime, autoplay: false });
    page.live = true;
    page.liveEdge = 3600;
    page.metadata();
    page.moverTick();
    await finishSeek(page);
    assert.equal(page.video.currentTime, expected);
    assert.equal(positions(page).at(-1), "PAUSED@" + expected);
  }
});

test("a seek carries over to the next stream candidate", async () => {
  const page = await openPage();
  page.metadataIsLate = true;
  await page.load("s1", ["https://a/1", "https://a/2"], { startTime: 60, autoplay: false });
  await page.command({ type: "seek", sessionId: "s1", position: 0 });
  // The first candidate got as far as its metadata.
  page.metadata();
  page.loads[0].reject({ severity: CRITICAL, category: 1, code: 1001, data: [] });
  await settle();
  page.loads[1].resolve();
  await settle();
  assert.equal(positions(page).at(-1), "PAUSED@0");
  page.metadata();
  page.moverTick();
  assert.ok(page.video.currentTime < 0.01, page.video.currentTime);
});

test("a superseded or stopped item leaves no position behind", async () => {
  const page = await openWithoutMetadata({ startTime: 60, autoplay: false });
  await page.command({ type: "seek", sessionId: "s1", position: 30 });
  // The old item's metadata arrives while it is unloaded.
  page.whileUnloading = () => page.video.dispatchEvent(new Event("loadedmetadata"));
  await page.load("s1", ["https://c/1"], { startTime: 7, autoplay: false }, 3);
  page.whileUnloading = () => {};
  page.loads.at(-1).resolve();
  await settle();
  assert.deepEqual(positions(page), ["BUFFERING@7", "PAUSED@7"]);
  page.metadata();
  assert.equal(page.video.currentTime, 7);

  await page.load("s1", ["https://d/1"], { startTime: 60, autoplay: false }, 4);
  page.loads.at(-1).resolve();
  await settle();
  await page.command({ type: "seek", sessionId: "s1", position: 30 });
  await page.command({ type: "stop", sessionId: "s1" });
  const idle = page.reports("state").at(-1);
  assert.deepEqual([idle.playerState, idle.currentTime], ["IDLE", 0]);
  await page.load("s2", ["https://e/1"], { autoplay: false }, 1);
  page.loads.at(-1).resolve();
  await settle();
  assert.equal(page.reports("state").at(-1).currentTime, 0);
});

test("an item that fails before its metadata reports no position", async () => {
  const page = await openWithoutMetadata({ startTime: 60, autoplay: false });
  const reported = page.reports("state").length;
  await page.shakaError({ severity: CRITICAL, category: 1, code: 1001, data: [] });
  assert.equal(page.reports("error").length, 1);
  await page.command({ type: "seek", sessionId: "s1", position: 5 });
  await page.command({ type: "pause", sessionId: "s1" });
  page.tick();
  assert.equal(page.reports("state").length, reported);
});

test("a manual quality choice does not outlive its item", async () => {
  const page = await openPage();
  await page.playing("s1");
  page.abrEnabled = false;
  await page.playing("s1");
  assert.equal(page.abrEnabled, true);
});

test("pause while play() is pending is not an error", async () => {
  const page = await openPage();
  await page.load("s1", ["https://a/1"]);
  page.loads[0].resolve();
  await settle();
  await page.command({ type: "pause", sessionId: "s1" });
  assert.deepEqual(page.reports("error"), []);
  assert.deepEqual(page.states().at(-1), ["s1", "PAUSED", null]);
});

test("pause and seek received during a load apply once it completes", async () => {
  const page = await openPage();
  await page.load("s1", ["https://a/1"]);
  await page.command({ type: "pause", sessionId: "s1" });
  await page.command({ type: "seek", sessionId: "s1", position: 42 });
  page.loads[0].resolve();
  await settle();
  assert.equal(page.video.paused, true);
  assert.equal(page.video.currentTime, 42);
  assert.deepEqual(page.states().at(-1), ["s1", "PAUSED", null]);
});

test("only critical Shaka errors end the session, without the failing URL", async () => {
  const page = await openPage();
  await page.playing("s1");
  const data = ["https://cdn.example/seg?token=secret", 403];
  await page.shakaError({ severity: RECOVERABLE, category: 1, code: 1001, data });
  assert.deepEqual(page.reports("error"), []);

  const message = "Shaka Error 1001 " + data[0];
  await page.shakaError({ severity: CRITICAL, category: 1, code: 1001, data, message });
  const [error] = page.reports("error");
  assert.equal(error.code, "SHAKA_1001");
  assert.equal(error.message, "NETWORK.BAD_HTTP_STATUS (1001)");
});

test("a failed live segment, which Shaka requests again, does not end the session", async () => {
  const page = await openPage();
  page.live = true;
  await page.playing("s1");
  for (const code of [1001, 1002, 1003]) {
    const error = { severity: CRITICAL, category: 1, code, data: [] };
    await page.shakaError(error);
    page.failureCallback(error);
  }
  assert.deepEqual(page.reports("error"), []);
  assert.equal(page.streamingRetries, 3);
  await page.shakaError({ severity: CRITICAL, category: 3, code: 3016, data: [] });
  assert.equal(page.reports("error")[0].code, "SHAKA_3016");
});

test("a live stream that stands still for a minute with failing segments ends", async () => {
  const page = await openPage();
  page.live = true;
  await page.playing("s1");
  const fail = async (now, position) => {
    page.now = now;
    page.video.currentTime = position;
    const error = { severity: CRITICAL, category: 1, code: 1001, data: ["https://a/?token=x"] };
    await page.shakaError(error);
    page.failureCallback(error);
    return page.reports("error").length;
  };
  assert.equal(await fail(0, 10), 0);
  assert.equal(await fail(59000, 10), 0);
  // It played on in between, so the time starts again.
  assert.equal(await fail(70000, 15), 0);
  assert.equal(await fail(129000, 15), 0);
  assert.equal(page.streamingRetries, 4);
  assert.equal(await fail(130000, 15), 1);
  assert.equal(page.streamingRetries, 4);
  assert.equal(page.reports("error")[0].message, "NETWORK.BAD_HTTP_STATUS (1001)");
});

test("an error of a stream that is not live gets no retry", async () => {
  const page = await openPage();
  await page.playing("s1");
  page.failureCallback({ severity: CRITICAL, category: 1, code: 1001, data: [] });
  assert.equal(page.streamingRetries, 0);
});

test("late segment requests of the old item do not get the new item's headers", async () => {
  const page = await openPage();
  const load = (token) =>
    page.command({
      type: "load",
      sessionId: "s1",
      media: { streams: [{ url: "https://a/x", headers: { "X-Token": token } }] },
    });
  const segmentHeaders = () => {
    const request = { uris: ["https://a/seg"], headers: {} };
    page.filters[0](1, request);
    return request.headers;
  };
  await load("old");
  let late;
  page.whileUnloading = () => {
    late = segmentHeaders();
  };
  await load("new");
  assert.deepEqual(late, { "X-Token": "old" });
  assert.deepEqual(segmentHeaders(), { "X-Token": "new" });
});

test("a key system the browser lacks falls through to the next stream", async () => {
  const page = await openPage();
  await page.command({
    type: "load",
    sessionId: "s1",
    media: {
      streams: [
        {
          url: "https://a/1",
          contentType: "application/dash+xml",
          drm: { system: "com.microsoft.playready", licenseUrl: "https://lic.example/" },
        },
        { url: "https://a/2", contentType: "video/mp4" },
      ],
    },
  });
  assert.deepEqual(Object.keys(page.drmServers), ["com.microsoft.playready"]);
  page.loads[0].reject({ severity: CRITICAL, category: 6, code: 6001, data: [] });
  await settle();
  assert.deepEqual(
    page.loads.map(({ url, mimeType }) => [url, mimeType]),
    [
      ["https://a/1", "application/dash+xml"],
      ["https://a/2", "video/mp4"],
    ],
  );
  assert.deepEqual(page.drmServers, {});
});

test("a load without autoplay stays paused until PLAY", async () => {
  const page = await openPage();
  await page.load("s1", ["https://a/1"], { autoplay: false });
  page.loads[0].resolve();
  await settle();
  assert.equal(page.video.paused, true);
  assert.deepEqual(page.states().at(-1), ["s1", "PAUSED", null]);
  await page.command({ type: "play", sessionId: "s1" });
  page.video.started();
  await settle();
  assert.deepEqual(page.states().at(-1), ["s1", "PLAYING", null]);
});

test("a playback start that fails for another reason ends the session", async () => {
  const page = await openPage();
  // The message alone does not make it an autoplay block.
  page.video.play = () => Promise.reject(named("NotSupportedError", "not allowed here"));
  await page.load("s1", ["https://a/1"]);
  page.loads[0].resolve();
  await settle();
  const [error] = page.reports("error");
  assert.equal(error.code, "PLAYBACK_PLAY_FAILED");
});

test("a pause before the muted autoplay retry prevents it", async () => {
  const page = await openPage();
  let plays = 0;
  page.video.play = () => {
    plays += 1;
    page.receive({ type: "pause", sessionId: "s1" });
    return Promise.reject(named("NotAllowedError"));
  };
  await page.load("s1", ["https://a/1"]);
  page.loads[0].resolve();
  await settle();
  assert.equal(plays, 1);
  assert.equal(page.video.muted, false);
  assert.deepEqual(page.states().at(-1), ["s1", "PAUSED", null]);
});

test("pause and play while the first play() is pending do not report PAUSED last", async () => {
  const page = await openPage();
  await page.load("s1", ["https://a/1"]);
  page.loads[0].resolve();
  await settle();
  page.video.readyState = 1;
  page.receive({ type: "pause", sessionId: "s1" });
  page.receive({ type: "play", sessionId: "s1" });
  await settle();
  assert.equal(page.video.paused, false);
  const paused = page.states().filter(([, state]) => state === "PAUSED");
  assert.equal(paused.length, 1, "only the PAUSE command reports it");
  assert.deepEqual(page.states().at(-1), ["s1", "BUFFERING", null]);
});

test("volume reports name the level, and a drag sends few of them", async () => {
  const page = await openPage();
  await page.playing("s1");
  const before = page.reports("volume").length;
  await page.command({ type: "volume", sessionId: "s1", level: 0.25, muted: true });
  assert.deepEqual(page.reports("volume").slice(before), [
    { type: "volume", sessionId: "s1", level: 0.25, muted: true },
  ]);
  page.runTimeouts();
  const confirmed = page.reports("volume").length;
  for (const level of [0.3, 0.4, 0.5]) {
    page.video.volume = level;
    page.video.dispatchEvent(new Event("volumechange"));
  }
  page.runTimeouts();
  assert.deepEqual(
    page.reports("volume").slice(confirmed).map((report) => report.level),
    [0.5],
  );
});

const SETTINGS = [
  { key: "quality", label: "Quality", kind: "choice", default: "auto", value: "auto", writable: true,
    options: [{ value: "auto", label: "Automatic" }, { value: "high", label: "High" }] },
  { key: "hdr", label: "HDR", kind: "boolean", default: false, value: false, writable: true },
  { key: "bitrate", label: "Bitrate", kind: "integer", default: 1, value: 1, writable: true, min: 0, max: 5000 },
  { key: "speed", label: "Speed", kind: "number", default: 1, value: 1, writable: true },
  { key: "locale", label: "Locale", kind: "string", default: "", value: "sv", writable: false },
  { key: "new", label: "New", kind: "color", default: "red", value: "red", writable: true },
];

async function openSettings() {
  const page = await openPage();
  const app = (revision, settings = SETTINGS) => ({
    appKey: "app",
    displayName: "App",
    revision,
    settings,
  });
  await page.command({ type: "settingsSnapshot", apps: [app(3)] });
  const find = (node, id) =>
    node.id === id ? node : node.children.map((child) => find(child, id)).find(Boolean);
  const row = (key) => {
    const [section] = page.element("settings-apps").children;
    const index = SETTINGS.findIndex((setting) => setting.key === key);
    return section.children[index + 1];
  };
  const control = (key) => find(row(key), "setting-app-" + key);
  const submit = (key, value) => {
    if (value !== undefined) control(key).value = value;
    row(key).dispatchEvent(new Event("submit"));
    return page.reports("settingsUpdate").at(-1);
  };
  return { page, app, control, submit };
}

test("a setting is submitted with its typed value and locked until the answer", async () => {
  const { page, app, control, submit } = await openSettings();
  const sent = submit("bitrate", "1e3");
  assert.deepEqual(sent.changes, { bitrate: 1000 });
  assert.deepEqual([sent.appKey, sent.expectedRevision], ["app", 3]);
  assert.equal(control("quality").disabled, true);
  submit("quality", "high");
  assert.equal(page.reports("settingsUpdate").length, 1);

  await page.command({
    type: "settingsUpdateResult",
    requestId: sent.requestId,
    status: "applied",
    app: app(4),
  });
  assert.equal(control("quality").disabled, false);
  const next = submit("quality", "high");
  assert.deepEqual([next.changes, next.expectedRevision], [{ quality: "high" }, 4]);
});

test("each kind of setting has its control; invalid and locked ones send nothing", async () => {
  const { page, control, submit } = await openSettings();
  assert.deepEqual([control("bitrate").min, control("bitrate").max], [0, 5000]);
  assert.equal(control("speed").min, undefined);
  assert.equal(control("hdr").type, "checkbox");
  assert.equal(control("locale").disabled, true);
  assert.equal(control("new"), undefined);
  submit("bitrate", "");
  submit("speed", " ");
  submit("bitrate", "1.5");
  submit("locale", "en");
  assert.deepEqual(page.reports("settingsUpdate"), []);
});

test("a critical error event during a load falls through to the next candidate", async () => {
  const page = await openPage();
  await page.load("s1", ["https://a/1", "https://a/2"]);
  await page.shakaError({ severity: CRITICAL, category: 6, code: 6007, data: [] });
  assert.equal(page.loads.at(-1).url, "https://a/2");
  assert.deepEqual(page.reports("error"), []);
});

test("a load keeps the user's mute but undoes the page's autoplay mute", async () => {
  const page = await openPage();
  await page.playing("s1");
  await page.command({ type: "volume", sessionId: "s1", level: 0.5, muted: true });
  await page.playing("s1");
  assert.equal(page.video.muted, true);

  await page.command({ type: "volume", sessionId: "s1", level: 0.5, muted: false });
  page.video.autoplayBlocked = true;
  await page.playing("s1");
  assert.equal(page.video.muted, true);
  page.video.autoplayBlocked = false;
  await page.playing("s1");
  assert.equal(page.video.muted, false);

  page.video.autoplayBlocked = true;
  await page.playing("s1");
  await page.command({ type: "volume", sessionId: "s1", level: 0.7, muted: true });
  page.video.autoplayBlocked = false;
  await page.playing("s1");
  assert.equal(page.video.muted, false, "a level change is not a mute");

  page.video.autoplayBlocked = true;
  await page.playing("s1");
  await page.command({ type: "volume", sessionId: "s1", level: 0.7, muted: true });
  page.video.autoplayBlocked = false;
  await page.playing("s1");
  assert.equal(page.video.muted, true, "a sender's mute stays");

  await page.command({ type: "volume", sessionId: "s1", level: 1, muted: false });
  page.video.autoplayBlocked = true;
  await page.playing("s1");
  await page.command({ type: "volume", sessionId: "s1", level: 1, muted: true });
  page.video.autoplayBlocked = false;
  await page.playing("s1");
  assert.equal(page.video.muted, false, "a volume-up at full volume is not a mute");
});

test("a blocked autoplay leaves the session paused, not failed", async () => {
  const page = await openPage();
  page.video.play = () => Promise.reject(named("NotAllowedError"));
  await page.load("s1", ["https://a/1"]);
  page.loads[0].resolve();
  await settle();
  assert.deepEqual(page.reports("error"), []);
  assert.deepEqual(page.states().at(-1), ["s1", "PAUSED", null]);
});

test("every closed connection stops playback; only a superseded tab stays closed", async () => {
  const page = await openPage();
  await page.playing("s1");
  const close = new Event("close");
  close.code = 1006;
  page.socket.dispatchEvent(close);
  await settle();
  assert.equal(page.video.paused, true);
  page.runTimeouts();
  assert.equal(page.sockets.length, 2, "reconnected");
  page.socket = page.sockets[1];
  page.socket.dispatchEvent(new Event("open"));
  assert.equal(page.reports("register").length, 1);

  // The retired receiver may still send a stop just before the close.
  for (const stopFirst of [false, true]) {
    await page.playing("s2");
    page.runTimeouts();
    const sockets = page.sockets.length;
    if (stopFirst) void page.command({ type: "stop", sessionId: "s2" });
    const superseded = new Event("close");
    superseded.code = 4001;
    page.socket.dispatchEvent(superseded);
    await settle();
    page.runTimeouts();
    assert.equal(page.sockets.length, sockets);
    assert.equal(page.video.paused, true);
    assert.equal(page.title.textContent, "Player active in another tab");
  }
});

test("each load plays at its own speed", async () => {
  const page = await openPage();
  const load = async (sessionId, media) => {
    await page.load(sessionId, ["https://cdn.example/a.mpd"], media);
    page.loads.at(-1).resolve();
    await settle();
    return page.video.playbackRate;
  };
  assert.equal(await load("s1", { playbackRate: 1.5 }), 1.5);
  for (const playbackRate of [undefined, null, 0, -1, 4.5, "2"]) {
    assert.equal(await load("s1", { playbackRate: 2 }), 2);
    assert.equal(await load("s1", { playbackRate }), 1, `rate ${playbackRate}`);
  }
});

test("a speed set during a load applies to what is being loaded", async () => {
  const page = await openPage();
  await page.playing("s1");
  await page.load("s1", ["https://cdn.example/b.mpd"], { playbackRate: 2 }, 2);
  await page.command({ type: "playbackrate", sessionId: "s1", rate: 1.25 });
  page.loads.at(-1).resolve();
  await settle();
  assert.equal(page.video.playbackRate, 1.25);
});

test("a speed that is invalid or for another session is ignored", async () => {
  const page = await openPage();
  await page.playing("s1");
  await page.command({ type: "playbackrate", sessionId: "s1", rate: 1.5 });
  assert.equal(page.video.playbackRate, 1.5);
  for (const command of [
    { sessionId: "s2", rate: 2 },
    { sessionId: "s1", rate: 0 },
    { sessionId: "s1", rate: 5 },
    { sessionId: "s1" },
  ]) {
    await page.command({ type: "playbackrate", ...command });
    assert.equal(page.video.playbackRate, 1.5);
  }
});

test("a title update changes only the active session's title", async () => {
  const page = await openPage();
  await page.playing("s1");
  await page.command({ type: "updatetitle", sessionId: "s1", title: " Chapter 2 " });
  await page.command({ type: "updatetitle", sessionId: "s2", title: "Other" });
  await page.command({ type: "updatetitle", sessionId: "s1", title: " " });
  assert.equal(page.title.textContent, "Chapter 2");
});

test("a stream's DRM certificate and robustness do not reach the next stream", async () => {
  const page = await openPage();
  const system = "com.widevine.alpha";
  const load = (drm) =>
    page.command({
      type: "load",
      sessionId: "s1",
      loadId: 1,
      media: { streams: [{ url: "https://cdn.example/a.mpd", drm }] },
    });
  const licenseUrl = "/proxy/s1/license";
  await load({ system, licenseUrl, serverCertificate: "AQID", audioRobustness: ["SW_SECURE_CRYPTO"] });
  const { serverCertificate, audioRobustness } = page.drmAdvanced[system];
  assert.deepEqual([...serverCertificate], [1, 2, 3]);
  assert.deepEqual([...audioRobustness], ["SW_SECURE_CRYPTO"]);

  await load({ system, licenseUrl });
  assert.deepEqual(Object.keys(page.drmAdvanced), []);
});

test("a zero outerWidth does not inflate reported screen resolution", async () => {
  const page = await openPage({
    screen: { width: 1920, height: 1080 },
    scale: 1,
    outerWidth: 0,
    innerWidth: 1920,
  });
  assert.deepEqual(page.reports("register")[0].player.capabilities.maxResolution, {
    width: 1920,
    height: 1080,
  });
});

test("pending play rejection after stop does not retry muted", async () => {
  const page = await openPage();
  let plays = 0;
  let rejectFirst;
  page.video.play = () => {
    plays += 1;
    if (plays === 1) {
      return new Promise((_resolve, reject) => {
        rejectFirst = reject;
      });
    }
    return Promise.resolve();
  };
  await page.load("s1", ["https://cdn.example/a.mpd"], { autoplay: true }, 1);
  page.loads.at(-1).resolve();
  await settle();
  assert.equal(plays, 1);
  await page.command({ type: "stop", sessionId: "s1" });
  rejectFirst(named("NotAllowedError", "blocked"));
  await settle();
  assert.equal(plays, 1);
  assert.equal(page.video.muted, false);
});

test("query params configure registration identity and audio capabilities without localStorage", async () => {
  const page = await openPage({
    origin:
      "http://127.0.0.1:8010/?id=line-out&name=Living+Room&model=Chromecast+Audio&kind=audio",
    drm: { "com.widevine.alpha": true },
    storedId: null,
  });
  const reg = page.reports("register")[0];
  assert.equal(reg.player.playerId, "line-out");
  assert.equal(reg.player.name, "Living Room");
  assert.equal(reg.player.model, "Chromecast Audio");
  assert.equal(reg.player.kind, "audio");
  assert.equal(reg.player.capabilities.platform, "browser");
  assert.deepEqual(reg.player.capabilities.drm, [{ system: "com.widevine.alpha" }]);
  assert.deepEqual(reg.player.capabilities.audioCodecs, ["aac", "opus"]);
  assert.equal(reg.player.capabilities.playbackRate, true);
  assert.equal("videoCodecs" in reg.player.capabilities, false);
  assert.equal("maxResolution" in reg.player.capabilities, false);
  assert.equal("hdrFormats" in reg.player.capabilities, false);
  assert.equal("frameRates" in reg.player.capabilities, false);
  assert.equal("subtitleFormats" in reg.player.capabilities, false);
  assert.equal(page.storageWrites, undefined);
});

test("fixedVolume pins volume, ignores volume commands, suppresses reports, and blocks autoplay mute", async () => {
  const page = await openPage({
    origin: "http://127.0.0.1:8010/?id=line-out&fixedVolume=1",
  });
  page.video.volume = 0.2;
  page.video.muted = true;
  await page.load("s1", ["https://cdn.example/a.mpd"], { autoplay: true }, 1);
  page.loads.at(-1).resolve();
  await settle();
  assert.equal(page.video.volume, 1);
  assert.equal(page.video.muted, false);

  await page.command({ type: "volume", sessionId: "s1", level: 0.3, muted: true });
  page.runTimeouts();
  assert.equal(page.video.volume, 1);
  assert.equal(page.video.muted, false);
  assert.equal(page.reports("volume").length, 0);

  page.video.dispatchEvent(new Event("volumechange"));
  page.runTimeouts();
  assert.equal(page.reports("volume").length, 0);

  page.video.autoplayBlocked = true;
  await page.command({ type: "play", sessionId: "s1" });
  assert.equal(page.video.muted, false);
});

test("control characters in query params are ignored and fall back to defaults", async () => {
  const page = await openPage({
    origin: "http://127.0.0.1:8010/?id=line-out%0A&name=Bad%09Name&model=Bad%1FModel&kind=invalid",
  });
  const reg = page.reports("register")[0];
  assert.equal(reg.player.playerId, "tab-id");
  assert.equal(reg.player.name, "Browser");
  assert.equal("model" in reg.player, false);
  assert.equal("kind" in reg.player, false);
  assert.ok(Array.isArray(reg.player.capabilities.videoCodecs));
});

test("authToken and identity in URL fragment are sent on register and scrubbed from history", async () => {
  const page = await openPage({
    origin:
      "http://127.0.0.1:8010/#id=line-out&name=Line+Out&kind=audio&fixedVolume=1&authToken=secret-token-123",
  });
  const reg = page.reports("register")[0];
  assert.equal(reg.player.playerId, "line-out");
  assert.equal(reg.player.name, "Line Out");
  assert.equal(reg.player.kind, "audio");
  assert.equal(reg.authToken, "secret-token-123");
  assert.equal(page.replacedUrl, "/");

  // fixedVolume=1 from the fragment must take effect on load and on volume commands.
  page.video.volume = 0.25;
  page.video.muted = true;
  await page.command({ type: "volume", sessionId: "s1", level: 0.4, muted: true });
  page.runTimeouts();
  assert.equal(page.video.volume, 0.25);
  assert.equal(page.reports("volume").length, 0);

  await page.load("s1", ["https://cdn.example/a.mpd"], { autoplay: true }, 1);
  page.loads.at(-1).resolve();
  await settle();
  assert.equal(page.video.volume, 1);
  assert.equal(page.video.muted, false);

  page.video.volume = 0.25;
  page.video.muted = true;
  await page.command({ type: "volume", sessionId: "s1", level: 0.2, muted: true });
  page.runTimeouts();
  assert.equal(page.video.volume, 1);
  assert.equal(page.video.muted, false);
  assert.equal(page.reports("volume").length, 0);
});

test("CLOSE_CODE_REJECTED stops reconnecting and displays the close reason", async () => {
  const page = await openPage();
  await page.playing("s1");
  const sockets = page.sockets.length;
  const rejected = new Event("close");
  rejected.code = 4003;
  rejected.reason = "invalid player auth token";
  page.socket.dispatchEvent(rejected);
  await settle();
  page.runTimeouts();
  assert.equal(page.sockets.length, sockets);
  assert.equal(page.video.paused, true);
  assert.equal(page.title.textContent, "invalid player auth token");
});
