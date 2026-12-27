(() => {
  const app = {
    ws: null,
    reconnectTimer: null,
    volumeTimer: null,
    activeSessionId: null,
    player: null,
    playerId: null,
    // The active session's latest load, echoed in its state and error reports.
    activeLoadId: 0,
    lastStateKey: "",
    autoplayMuted: false,
    // LOAD/STOP run one at a time on this chain; each new one bumps the
    // generation and interrupts the one that is running.
    lifecycle: Promise.resolve(),
    generation: 0,
    loading: false,
    // True while the element holds the active session's media. Only then do
    // the element's state and errors describe that session.
    mediaReady: false,
    // What the session last asked for, so that a late retry does not undo a pause.
    shouldPlay: false,
    // Whether the element has the position of the media. Shaka's load() resolves
    // before that: it moves the element to the start once there is metadata.
    positionKnown: false,
    // The start position the latest load asked for.
    startTime: 0,
    // Target position of a seek waiting until the element can take it.
    seekWhenLoaded: null,
    // The speed the session asked for; loading a stream resets the element's.
    playbackRate: 1,
    rejectLoad: null,
    // Where and since when a live stream stands still with failing segments.
    liveFailure: null,
    streamHeaders: {},
    drmSystems: [],
    connected: false,
    settingsReady: false,
    settingsApps: [],
    pendingSettings: new Map(),
    settingsRequestSequence: 0,
  };

  function cleanParam(params, key) {
    const raw = params.get(key);
    if (typeof raw !== "string") return null;
    for (let i = 0; i < raw.length; i += 1) {
      const code = raw.charCodeAt(i);
      if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) return null;
    }
    const trimmed = raw.trim();
    return trimmed || null;
  }

  function parsePageConfig() {
    const config = {
      id: null,
      name: null,
      model: null,
      kind: null,
      fixedVolume: false,
      authToken: null,
    };
    let url;
    try {
      url = new URL(window.location.href);
    } catch {
      return config;
    }
    const searchParams = url.searchParams;
    let hashParams = null;
    if (url.hash && url.hash.length > 1) {
      const parsedHash = new URLSearchParams(url.hash.slice(1));
      const token = cleanParam(parsedHash, "authToken");
      if (token !== null) {
        config.authToken = token;
        hashParams = parsedHash;
        try {
          window.history?.replaceState?.(null, "", url.pathname + url.search);
        } catch {
          /* ignore history errors */
        }
      }
    }
    const getParam = (key) =>
      (hashParams ? cleanParam(hashParams, key) : null) ?? cleanParam(searchParams, key);
    config.id = getParam("id");
    config.name = getParam("name");
    config.model = getParam("model");
    const kind = getParam("kind")?.toLowerCase();
    if (kind === "audio" || kind === "video") config.kind = kind;
    const fixedVolume = getParam("fixedVolume")?.toLowerCase();
    config.fixedVolume = fixedVolume === "1" || fixedVolume === "true";
    return config;
  }

  const pageConfig = parsePageConfig();

  // Matches `MAX_PLAYBACK_RATE` in `crates/vibecast-sdk/src/types.rs`.
  const MAX_PLAYBACK_RATE = 4.0;
  function isValidPlaybackRate(rate) {
    return typeof rate === "number" && Number.isFinite(rate) && rate > 0 && rate <= MAX_PLAYBACK_RATE;
  }

  const connectionEl = document.getElementById("connection");
  const sessionEl = document.getElementById("session");
  const stateEl = document.getElementById("state");
  const titleEl = document.getElementById("title");
  const subtitleEl = document.getElementById("subtitle");
  const logEl = document.getElementById("log");
  const videoEl = document.getElementById("video");
  const trackControlsEl = document.getElementById("track-controls");
  const qualityControlEl = document.getElementById("quality-control");
  const qualitySelectEl = document.getElementById("quality-select");
  const audioControlEl = document.getElementById("audio-control");
  const audioSelectEl = document.getElementById("audio-select");
  const textControlEl = document.getElementById("text-control");
  const textSelectEl = document.getElementById("text-select");
  const btnCopy = document.getElementById("btn-copy");
  const btnClear = document.getElementById("btn-clear");
  const settingsEl = document.getElementById("settings-apps");
  const settingsStateEl = document.getElementById("settings-state");
  const IDLE_TITLE = titleEl.textContent;
  const IDLE_SUBTITLE = subtitleEl.textContent;

  // ---------------------------------------------------------------------------
  // Shaka error code lookup
  // ---------------------------------------------------------------------------

  // The key of `value` in one of Shaka's enums.
  function enumName(values, value) {
    return Object.keys(values).find((name) => values[name] === value);
  }

  // How long a live stream may stand still while its segment requests fail.
  const LIVE_FAILURE_LIMIT_MS = 60000;

  // Close code the bridge sends when another connection took over this player id.
  const CLOSE_CODE_SUPERSEDED = 4001;

  // Close code the bridge sends when registration is rejected by loopback or token policy.
  const CLOSE_CODE_REJECTED = 4003;

  const PING_INTERVAL_MS = 15000;

  const PANEL_SIDES = [720, 1080, 1280, 1440, 1920, 2160, 2560, 3840];

  // Chrome's page zoom levels below 100%.
  const ZOOM_LEVELS = [1 / 4, 1 / 3, 1 / 2, 2 / 3, 3 / 4, 4 / 5, 9 / 10];

  // Dragging a volume slider changes the level many times a second, and the
  // receiver tells every sender about each report.
  const VOLUME_REPORT_INTERVAL_MS = 200;

  // The receiver takes levels this close for equal too.
  const VOLUME_EPSILON = 0.001;

  // Error `data` can hold request URLs with CDN tokens: it stays in the on-page
  // log (`detail`) and out of this message, which is sent to the server.
  function formatShakaError(detail) {
    if (!detail || typeof detail !== "object") return String(detail);
    const code = detail.code;
    const category = detail.category;
    const codeName = enumName(shaka.util.Error.Code, code) || "UNKNOWN";
    const catName = enumName(shaka.util.Error.Category, category) || "CAT_" + category;
    return catName + "." + codeName + " (" + code + ")";
  }

  // ---------------------------------------------------------------------------
  // Logging
  // ---------------------------------------------------------------------------

  const MAX_LOG_LINES = 500;

  function errorMessage(error) {
    return error instanceof Error ? error.message : String(error);
  }

  function ts() {
    return new Date().toLocaleTimeString("en-GB", { hour12: false });
  }

  /**
   * Append a log entry.
   *  kind: "info" | "ws-send" | "ws-recv" | "net" | "err"
   *  message: short summary text
   *  detail: optional object to render as formatted JSON block
   */
  function pushLog(kind, message, detail) {
    const entry = document.createElement("div");
    entry.className = "log-entry " + kind;

    const timestamp = document.createElement("span");
    timestamp.className = "ts";
    timestamp.textContent = ts() + "  ";
    entry.appendChild(timestamp);

    entry.appendChild(document.createTextNode(message));

    if (detail !== undefined && detail !== null) {
      const json = document.createElement("span");
      json.className = "log-json";
      try {
        json.textContent = JSON.stringify(detail, null, 2);
      } catch {
        json.textContent = String(detail);
      }
      entry.appendChild(json);
    }

    logEl.prepend(entry);
    while (logEl.childElementCount > MAX_LOG_LINES) {
      logEl.removeChild(logEl.lastChild);
    }
  }

  // Filter toggles.
  document.querySelectorAll(".log-filter").forEach((btn) => {
    btn.addEventListener("click", () => {
      const kind = btn.dataset.kind;
      btn.classList.toggle("active");
      logEl.classList.toggle("hide-" + kind);
    });
  });

  // Copy / clear buttons.
  const copyIconSvg = btnCopy.innerHTML;
  const checkIconSvg = '<svg viewBox="0 0 24 24"><path d="M20 6L9 17l-5-5"/></svg>';

  btnCopy.addEventListener("click", () => {
    const lines = [];
    for (const el of logEl.children) {
      // Only copy visible entries.
      const isVisible =
        el.offsetParent !== null && window.getComputedStyle(el).display !== "none";
      if (isVisible) {
        lines.push(el.textContent);
      }
    }
    navigator.clipboard.writeText(lines.reverse().join("\n")).then(() => {
      btnCopy.innerHTML = checkIconSvg;
      btnCopy.classList.add("copied");
      setTimeout(() => {
        btnCopy.innerHTML = copyIconSvg;
        btnCopy.classList.remove("copied");
      }, 1500);
    });
  });

  btnClear.addEventListener("click", () => {
    logEl.innerHTML = "";
    pushLog("info", "Log cleared");
  });

  function setConnected(connected) {
    app.connected = connected;
    if (!connected) {
      app.settingsReady = false;
      app.pendingSettings.clear();
    }
    connectionEl.dataset.connected = String(connected);
    connectionEl.textContent = connected ? "connected" : "disconnected";
    renderSettings();
  }

  function wsUrl() {
    const wsProtocol = window.location.protocol === "https:" ? "wss" : "ws";
    return wsProtocol + "://" + window.location.host + "/player";
  }

  // ---------------------------------------------------------------------------
  // Registration: announce this player's identity + capabilities on connect.
  // ---------------------------------------------------------------------------

  function playerId() {
    if (pageConfig.id !== null) {
      app.playerId = pageConfig.id;
      return app.playerId;
    }
    if (app.playerId) return app.playerId;

    let id = null;
    try {
      id = window.localStorage.getItem("vibecast_player_id");
    } catch {
      id = null;
    }
    if (!id) {
      id =
        window.crypto && window.crypto.randomUUID
          ? window.crypto.randomUUID()
          : "browser-" + Math.random().toString(16).slice(2);
      try {
        window.localStorage.setItem("vibecast_player_id", id);
      } catch {
        /* storage unavailable: fall back to an ephemeral id */
      }
    }
    app.playerId = id;
    return id;
  }

  function detectVideoCodecs() {
    const checks = [
      ["h264", 'video/mp4; codecs="avc1.640028"'],
      ["hevc", 'video/mp4; codecs="hvc1.1.6.L93.B0"'],
      ["vp9", 'video/webm; codecs="vp9"'],
      ["av1", 'video/mp4; codecs="av01.0.05M.08"'],
    ];
    const ms = window.MediaSource;
    const out = [];
    for (const [name, mime] of checks) {
      if (ms && ms.isTypeSupported && ms.isTypeSupported(mime)) out.push(name);
    }
    return out.length ? out : ["h264"];
  }

  // The page zoom if it is below 100%, else 1. The window's outer size does not
  // follow the zoom, and its frame makes the ratio slightly inexact.
  function zoomedOut() {
    const zoom = window.outerWidth / window.innerWidth;
    if (!(zoom > 0 && zoom < 0.95)) return 1;
    const distance = (level) => Math.abs(level - zoom);
    return ZOOM_LEVELS.reduce((a, b) => (distance(b) < distance(a) ? b : a));
  }

  // The screen in physical pixels, landscape. `window.screen` holds whole CSS
  // pixels, so scaling back can miss a panel's size by up to one of them, and
  // apps choose a quality tier by exact sizes. Chrome counts page zoom in
  // `devicePixelRatio` but not in `screen`, so undo zooming out. Zooming in
  // registers more than the panel has, which only costs bandwidth.
  function screenResolution() {
    const screen = window.screen || {};
    const ratio = window.devicePixelRatio || 1;
    const scale = Math.max(1, ratio / zoomedOut());
    const sides = [screen.width || 1920, screen.height || 1080].map((css) => {
      const pixels = css * scale;
      const panel = PANEL_SIDES.find((side) => Math.abs(side - pixels) < scale);
      return panel || Math.round(pixels);
    });
    return { width: Math.max(...sides), height: Math.min(...sides) };
  }

  function buildRegisterFrame() {
    const capabilities = {
      platform: "browser",
      drm: app.drmSystems.map((system) => ({ system })),
      audioCodecs: ["aac", "opus"],
      playbackRate: true,
    };
    if (pageConfig.kind !== "audio") {
      capabilities.videoCodecs = detectVideoCodecs();
      capabilities.maxResolution = screenResolution();
      capabilities.hdrFormats = [];
      capabilities.frameRates = [24, 25, 30, 50, 60];
      capabilities.subtitleFormats = ["vtt", "ttml"];
    }
    const player = {
      playerId: playerId(),
      name: pageConfig.name || "Browser",
      capabilities,
    };
    if (pageConfig.model !== null) player.model = pageConfig.model;
    if (pageConfig.kind !== null) player.kind = pageConfig.kind;
    const frame = {
      type: "register",
      player,
    };
    if (pageConfig.authToken !== null) frame.authToken = pageConfig.authToken;
    return frame;
  }

  // ---------------------------------------------------------------------------
  // WebSocket send helpers
  // ---------------------------------------------------------------------------

  function canSend() {
    return app.ws !== null && app.ws.readyState === WebSocket.OPEN;
  }

  function wsSend(payload) {
    const json = JSON.stringify(payload);
    app.ws.send(json);
    const logPayload =
      payload.type === "settingsUpdate"
        ? {
            type: payload.type,
            requestId: payload.requestId,
            appKey: payload.appKey,
            expectedRevision: payload.expectedRevision,
            changedKeys: Object.keys(payload.changes),
          }
        : payload;
    pushLog("ws-send", ">> " + payload.type, logPayload);
  }

  // Report a fatal error. The receiver tears the session's media down, so the
  // element's state must not be reported for it afterwards.
  function failSession(sessionId, code, message) {
    app.mediaReady = false;
    app.loading = false;
    app.shouldPlay = false;
    app.seekWhenLoaded = null;
    app.positionKnown = false;
    videoEl.pause();
    if (!canSend()) return;
    wsSend({ type: "error", sessionId, loadId: app.activeLoadId, code, message });
    stateEl.textContent = "IDLE (ERROR)";
  }

  // Whether the element cannot tell or change the position of the media yet.
  function isOpening() {
    return app.loading || !app.positionKnown;
  }

  // Shaka takes an element at 0 for one that nobody has moved, and moves it to
  // the start.
  function seekElement(position) {
    videoEl.currentTime = Math.max(position, 0.001);
  }

  function applyHeldSeek() {
    if (isOpening() || app.seekWhenLoaded === null) return;
    seekElement(app.seekWhenLoaded);
    app.seekWhenLoaded = null;
  }

  function sendStateReport(
    sessionId,
    playerState,
    idleReason = null,
    force = false,
    loadId = app.activeLoadId,
  ) {
    if (!canSend()) return;

    let currentTime = Number.isFinite(videoEl.currentTime) ? videoEl.currentTime : 0;
    // Shaka gives a live stream's element a finite placeholder duration.
    const isLive = app.player !== null && app.player.isLive();
    let duration = Number.isFinite(videoEl.duration) && !isLive ? videoEl.duration : null;
    if (isOpening() && sessionId === app.activeSessionId) {
      // The element still holds the previous item, or nothing.
      currentTime = app.seekWhenLoaded ?? app.startTime;
      duration = null;
    }
    const roundedTime = Math.round(currentTime * 10) / 10;
    const roundedDuration = duration === null ? "none" : String(Math.round(duration * 10) / 10);
    const key = [sessionId, playerState, idleReason || "none", roundedTime, roundedDuration].join("|");

    if (!force && key === app.lastStateKey) return;

    app.lastStateKey = key;
    const payload = {
      type: "state",
      sessionId,
      loadId,
      playerState,
      currentTime,
    };
    if (duration !== null) payload.duration = duration;
    if (idleReason !== null) payload.idleReason = idleReason;

    wsSend(payload);
    stateEl.textContent =
      idleReason === null ? playerState : playerState + " (" + idleReason + ")";
  }

  function enforceFixedVolume() {
    if (!pageConfig.fixedVolume) return;
    if (videoEl.volume !== 1) videoEl.volume = 1;
    if (videoEl.muted) videoEl.muted = false;
  }

  // Report the element's volume, so the receiver shows the real level and
  // forwards receiver-level volume changes (phone keys, device slider) here.
  function sendVolumeReport() {
    if (pageConfig.fixedVolume) return;
    if (!canSend() || app.activeSessionId === null) return;
    wsSend({
      type: "volume",
      sessionId: app.activeSessionId,
      level: videoEl.volume,
      muted: videoEl.muted,
    });
  }

  function scheduleVolumeReport() {
    if (pageConfig.fixedVolume) return;
    if (app.volumeTimer !== null) return;
    app.volumeTimer = window.setTimeout(() => {
      app.volumeTimer = null;
      sendVolumeReport();
    }, VOLUME_REPORT_INTERVAL_MS);
  }

  function sendCurrentState(force = false) {
    if (app.activeSessionId === null || !app.mediaReady) return;

    if (videoEl.ended) {
      sendStateReport(app.activeSessionId, "IDLE", "FINISHED", force);
      return;
    }
    if (videoEl.seeking) {
      sendStateReport(app.activeSessionId, "BUFFERING", null, force);
      return;
    }
    if (!videoEl.paused && videoEl.readyState < HTMLMediaElement.HAVE_FUTURE_DATA) {
      sendStateReport(app.activeSessionId, "BUFFERING", null, force);
      return;
    }

    const state = videoEl.paused ? "PAUSED" : "PLAYING";
    sendStateReport(app.activeSessionId, state, null, force);
  }

  // ---------------------------------------------------------------------------
  // UI helpers
  // ---------------------------------------------------------------------------

  function qualityKey(track) {
    return [track.height || 0, track.frameRate || 0, track.videoCodec || ""].join("|");
  }

  function audioKey(track) {
    return JSON.stringify([
      track.language || "und",
      track.label || "",
      Array.isArray(track.roles) ? track.roles : [],
    ]);
  }

  function setOptions(select, options, selectedValue) {
    select.replaceChildren();
    for (const option of options) {
      const element = document.createElement("option");
      element.value = option.value;
      element.textContent = option.label;
      select.appendChild(element);
    }
    if (options.some((option) => option.value === selectedValue)) {
      select.value = selectedValue;
    }
  }

  function settingsRequestId() {
    if (window.crypto && window.crypto.randomUUID) return window.crypto.randomUUID();
    app.settingsRequestSequence += 1;
    return "browser-settings-" + Date.now() + "-" + app.settingsRequestSequence;
  }

  function inputElement(type) {
    const control = document.createElement("input");
    control.type = type;
    return control;
  }

  function numberControl(setting, step) {
    const control = inputElement("number");
    control.step = step;
    control.required = true;
    if (setting.min !== undefined) control.min = setting.min;
    if (setting.max !== undefined) control.max = setting.max;
    control.value = setting.value;
    return control;
  }

  // An empty input has no value; Number("") would make it 0.
  function numberValue(control) {
    return control.value.trim() === "" ? undefined : Number(control.value);
  }

  // How to show and read each kind of setting. A value of `undefined` is invalid.
  const SETTING_KINDS = {
    choice: {
      control: (setting) => {
        const control = document.createElement("select");
        setOptions(control, setting.options, setting.value);
        return control;
      },
      value: (control) => control.value,
    },
    boolean: {
      control: (setting) => {
        const control = inputElement("checkbox");
        control.checked = setting.value;
        control.className = "settings-toggle-input";
        return control;
      },
      value: (control) => control.checked,
    },
    string: {
      control: (setting) => {
        const control = inputElement("text");
        control.value = setting.value;
        return control;
      },
      value: (control) => control.value,
    },
    integer: {
      control: (setting) => numberControl(setting, "1"),
      value: (control) => {
        const value = numberValue(control);
        return Number.isSafeInteger(value) ? value : undefined;
      },
    },
    number: {
      control: (setting) => numberControl(setting, "any"),
      value: (control) => {
        const value = numberValue(control);
        return Number.isFinite(value) ? value : undefined;
      },
    },
  };

  // Whether the setting cannot be changed now, or never.
  function isLocked(appSettings, setting) {
    return (
      setting.writable === false ||
      !app.connected ||
      !app.settingsReady ||
      app.pendingSettings.has(appSettings.appKey)
    );
  }

  function submitSetting(appSettings, setting, value) {
    if (isLocked(appSettings, setting) || !canSend() || value === undefined) return;

    const requestId = settingsRequestId();
    app.pendingSettings.set(appSettings.appKey, requestId);
    wsSend({
      type: "settingsUpdate",
      requestId,
      appKey: appSettings.appKey,
      expectedRevision: appSettings.revision,
      changes: { [setting.key]: value },
    });
    renderSettings();
  }

  function renderSetting(appSettings, setting) {
    const row = document.createElement("form");
    row.className = "setting-row";

    const copy = document.createElement("div");
    copy.className = "setting-copy";
    const label = document.createElement("label");
    label.textContent = setting.label;
    copy.appendChild(label);
    if (setting.description) {
      const description = document.createElement("p");
      description.textContent = setting.description;
      copy.appendChild(description);
    }

    const actions = document.createElement("div");
    actions.className = "setting-actions";
    const kind = SETTING_KINDS[setting.kind];
    if (!kind) {
      const unsupported = document.createElement("span");
      unsupported.className = "setting-unsupported";
      unsupported.textContent = "Unsupported type: " + setting.kind;
      actions.appendChild(unsupported);
    } else {
      const locked = isLocked(appSettings, setting);
      const control = kind.control(setting);
      control.disabled = locked;
      const controlId = "setting-" + appSettings.appKey + "-" + setting.key;
      control.id = controlId;
      label.htmlFor = controlId;

      if (setting.kind === "boolean") {
        const toggle = document.createElement("label");
        toggle.className = "settings-toggle";
        toggle.htmlFor = controlId;
        toggle.appendChild(control);
        const track = document.createElement("span");
        track.className = "settings-toggle-track";
        toggle.appendChild(track);
        actions.appendChild(toggle);
      } else {
        actions.appendChild(control);
      }

      const apply = document.createElement("button");
      apply.type = "submit";
      apply.className = "setting-apply";
      apply.textContent = "Apply";
      apply.disabled = locked;
      actions.appendChild(apply);

      const reset = document.createElement("button");
      reset.type = "button";
      reset.className = "setting-reset";
      reset.textContent = "Reset";
      reset.title = "Reset to " + String(setting.default);
      reset.disabled = locked;
      reset.addEventListener("click", () => submitSetting(appSettings, setting, null));
      actions.appendChild(reset);

      row.addEventListener("submit", (event) => {
        event.preventDefault();
        if (!row.reportValidity()) return;
        submitSetting(appSettings, setting, kind.value(control));
      });
    }

    row.append(copy, actions);
    return row;
  }

  function renderSettings() {
    if (!settingsEl || !settingsStateEl) return;
    settingsStateEl.textContent = app.settingsReady
      ? "live"
      : app.connected
        ? "synchronizing"
        : "read only";
    settingsStateEl.dataset.connected = String(app.connected && app.settingsReady);
    settingsEl.replaceChildren();

    const configurableApps = app.settingsApps.filter(
      (appSettings) => Array.isArray(appSettings.settings) && appSettings.settings.length > 0,
    );
    if (configurableApps.length === 0) {
      const empty = document.createElement("p");
      empty.className = "settings-empty";
      if (!app.connected) empty.textContent = "Settings appear when the player connects.";
      else if (!app.settingsReady) empty.textContent = "Waiting for the settings catalog...";
      else empty.textContent = "No app settings are available for this player.";
      settingsEl.appendChild(empty);
      return;
    }

    for (const appSettings of configurableApps) {
      const pending = app.pendingSettings.has(appSettings.appKey);
      const section = document.createElement("section");
      section.className = "settings-app";

      const header = document.createElement("header");
      const heading = document.createElement("h3");
      heading.textContent = appSettings.displayName;
      const revision = document.createElement("span");
      revision.className = "settings-revision";
      revision.textContent = pending ? "updating" : "rev " + appSettings.revision;
      header.append(heading, revision);
      section.appendChild(header);

      for (const setting of appSettings.settings) {
        section.appendChild(renderSetting(appSettings, setting));
      }
      settingsEl.appendChild(section);
    }
  }

  function replaceSettingsSnapshot(message) {
    if (!Array.isArray(message.apps)) throw new Error("settings snapshot apps must be an array");
    app.settingsApps = message.apps;
    app.settingsReady = true;
    renderSettings();
  }

  function applySettingsResult(message) {
    const replacement = message.app;
    if (!replacement || typeof replacement.appKey !== "string") {
      throw new Error("settings result must include an app");
    }
    if (app.pendingSettings.get(replacement.appKey) !== message.requestId) {
      throw new Error("settings result does not match a pending request");
    }

    const index = app.settingsApps.findIndex((candidate) => candidate.appKey === replacement.appKey);
    if (index === -1) app.settingsApps.push(replacement);
    else app.settingsApps[index] = replacement;
    app.pendingSettings.delete(replacement.appKey);
    renderSettings();
  }

  function audioLabel(track) {
    if (track.label) return track.label;
    const language = track.language && track.language !== "und" ? track.language : "Unknown";
    const roles = Array.isArray(track.roles) ? track.roles.filter((role) => role !== "main") : [];
    return roles.length ? language + " (" + roles.join(", ") + ")" : language;
  }

  function refreshTrackControls() {
    const player = app.player;
    if (player === null) return;

    const variants = player.getVariantTracks();
    const activeVariant = variants.find((track) => track.active) || null;
    const qualities = new Map();
    for (const track of variants) {
      if (!track.height) continue;
      const key = qualityKey(track);
      if (!qualities.has(key)) qualities.set(key, track);
    }
    const qualityOptions = Array.from(qualities.entries())
      .sort((left, right) => {
        const a = left[1];
        const b = right[1];
        return b.height - a.height || (b.frameRate || 0) - (a.frameRate || 0);
      })
      .map(([key, track]) => {
        const fps = track.frameRate ? " " + Math.round(track.frameRate) + "fps" : "";
        const codec = track.videoCodec ? " " + track.videoCodec.split(".")[0].toUpperCase() : "";
        return { value: key, label: track.height + "p" + fps + codec };
      });
    qualityOptions.unshift({ value: "auto", label: "Auto" });
    const abrEnabled = player.getConfiguration().abr.enabled;
    setOptions(
      qualitySelectEl,
      qualityOptions,
      abrEnabled || activeVariant === null ? "auto" : qualityKey(activeVariant),
    );
    qualityControlEl.hidden = qualities.size <= 1;

    const audioTracks = new Map();
    for (const track of variants) {
      const key = audioKey(track);
      if (!audioTracks.has(key)) audioTracks.set(key, track);
    }
    const audioOptions = Array.from(audioTracks.entries())
      .map(([key, track]) => ({ value: key, label: audioLabel(track) }))
      .sort((left, right) => left.label.localeCompare(right.label));
    setOptions(audioSelectEl, audioOptions, activeVariant ? audioKey(activeVariant) : "");
    audioControlEl.hidden = audioTracks.size <= 1;

    const textTracks = player.getTextTracks();
    const activeText = textTracks.find((track) => track.active) || null;
    const textOptions = [{ value: "off", label: "Off" }];
    for (const track of textTracks) {
      const generated = Array.isArray(track.roles) && track.roles.includes("caption");
      textOptions.push({
        value: String(track.id),
        label: track.label || (track.language || "Unknown") + (generated ? " (captions)" : ""),
      });
    }
    setOptions(
      textSelectEl,
      textOptions,
      player.isTextTrackVisible() && activeText ? String(activeText.id) : "off",
    );
    textControlEl.hidden = textTracks.length === 0;

    trackControlsEl.hidden =
      qualityControlEl.hidden && audioControlEl.hidden && textControlEl.hidden;
  }

  function resetTrackControls() {
    qualitySelectEl.replaceChildren();
    audioSelectEl.replaceChildren();
    textSelectEl.replaceChildren();
    qualityControlEl.hidden = true;
    audioControlEl.hidden = true;
    textControlEl.hidden = true;
    trackControlsEl.hidden = true;
  }

  qualitySelectEl.addEventListener("change", () => {
    const player = app.player;
    if (player === null) return;
    if (qualitySelectEl.value === "auto") {
      player.configure({ abr: { enabled: true } });
      refreshTrackControls();
      return;
    }

    const tracks = player.getVariantTracks();
    const active = tracks.find((track) => track.active) || null;
    const currentAudio = active ? audioKey(active) : null;
    const target =
      tracks.find(
        (track) => qualityKey(track) === qualitySelectEl.value && audioKey(track) === currentAudio,
      ) || tracks.find((track) => qualityKey(track) === qualitySelectEl.value);
    if (!target) return;
    player.configure({ abr: { enabled: false } });
    player.selectVariantTrack(target, true, 2);
    refreshTrackControls();
  });

  audioSelectEl.addEventListener("change", () => {
    const player = app.player;
    if (player === null) return;
    const tracks = player.getVariantTracks();
    const active = tracks.find((track) => track.active) || null;
    const currentQuality = active ? qualityKey(active) : null;
    const target =
      tracks.find(
        (track) => audioKey(track) === audioSelectEl.value && qualityKey(track) === currentQuality,
      ) || tracks.find((track) => audioKey(track) === audioSelectEl.value);
    if (!target) return;
    const role = Array.isArray(target.roles) ? target.roles[0] || "" : "";
    player.selectAudioLanguage(target.language || "und", role);
    player.selectVariantTrack(target, true, 2);
    refreshTrackControls();
  });

  textSelectEl.addEventListener("change", () => {
    const player = app.player;
    if (player === null) return;
    if (textSelectEl.value === "off") {
      player.setTextTrackVisibility(false);
      refreshTrackControls();
      return;
    }
    const track = player
      .getTextTracks()
      .find((candidate) => String(candidate.id) === textSelectEl.value);
    if (!track) return;
    player.selectTextTrack(track);
    player.setTextTrackVisibility(true);
    refreshTrackControls();
  });

  // Undo a mute the page applied to get past autoplay blocking. A mute the user
  // or a sender chose stays.
  function clearAutoplayMute() {
    if (app.autoplayMuted) videoEl.muted = false;
    app.autoplayMuted = false;
  }

  function resetSessionUi() {
    videoEl.controls = false;
    sessionEl.textContent = "-";
    titleEl.textContent = IDLE_TITLE;
    subtitleEl.textContent = IDLE_SUBTITLE;
    stateEl.textContent = "IDLE";
    resetTrackControls();
  }

  function isAutoplayBlocked(error) {
    return error?.name === "NotAllowedError";
  }

  // Start playback; resolves to whether it started. A pause or a newer command
  // interrupting play(), or an autoplay block, leaves the media paused; any other
  // failure is fatal to the session.
  async function safePlay(sessionId) {
    const generation = app.generation;
    let failure = null;
    try {
      await videoEl.play();
    } catch (error) {
      failure = error;
    }
    if (
      generation === app.generation &&
      app.mediaReady &&
      isAutoplayBlocked(failure) &&
      !videoEl.muted &&
      !pageConfig.fixedVolume &&
      app.shouldPlay
    ) {
      videoEl.muted = true;
      app.autoplayMuted = true;
      try {
        await videoEl.play();
        failure = null;
        pushLog("info", "Autoplay blocked with sound; resumed muted");
      } catch (error) {
        failure = error;
        if (generation === app.generation) clearAutoplayMute();
      }
    }
    if (failure === null) return true;

    const message = errorMessage(failure);
    if (
      generation !== app.generation ||
      !app.mediaReady ||
      (failure && failure.name === "AbortError")
    ) {
      pushLog("info", "Playback start interrupted: " + message);
    } else if (isAutoplayBlocked(failure)) {
      pushLog("err", "Playback start blocked: " + message);
    } else {
      pushLog("err", "Playback start failed: " + message);
      failSession(sessionId, "PLAYBACK_PLAY_FAILED", message);
    }
    return false;
  }

  // ---------------------------------------------------------------------------
  // DRM configuration
  // ---------------------------------------------------------------------------

  // The bridge builds its proxy URLs from its bind address, which may not be the
  // origin this page was opened at. Rebase them; other URLs pass through. The
  // receiver's proxy key starts with the session id, but media has a random token.
  function bridgeUrl(raw, sessionId) {
    let url;
    try {
      url = new URL(raw);
    } catch {
      return raw;
    }
    const isProxied =
      ["/license/", "/manifest/"].some((route) => url.pathname.startsWith(route + sessionId)) ||
      /^\/media\/[0-9a-f]{32}\/b\d+$/.test(url.pathname);
    return isProxied ? window.location.origin + url.pathname + url.search : raw;
  }

  function configureDrm(player, drm, sessionId) {
    // configure() merges, so an empty object would keep the previous stream's
    // servers; `undefined` restores the default.
    player.configure({
      drm: { servers: undefined, advanced: undefined },
      manifest: { dash: { keySystemsByURI: undefined } },
    });

    if (!drm || !drm.licenseUrl) {
      pushLog("info", "  drm: none (clear content)");
      return;
    }

    const keySystem = drm.system;
    const licenseUrl = bridgeUrl(drm.licenseUrl, sessionId);
    pushLog("info", "  drm: " + keySystem + " -> " + licenseUrl);

    const servers = {};
    servers[keySystem] = licenseUrl;
    const keySystemsByURI = {};
    if (keySystem === "org.w3.clearkey") {
      keySystemsByURI["urn:uuid:e2719d58-a985-b3c9-781a-b030af78d30e"] = "org.w3.clearkey";
    }

    const advanced = {};
    const advConfig = {};
    if (typeof drm.serverCertificate === "string" && drm.serverCertificate.trim()) {
      try {
        advConfig.serverCertificate = shaka.util.Uint8ArrayUtils.fromBase64(
          drm.serverCertificate.trim()
        );
      } catch (shakaErr) {
        pushLog("info", "  drm: Shaka base64 decode failed, trying atob: " + errorMessage(shakaErr));
        try {
          const bin = atob(drm.serverCertificate.trim());
          const bytes = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
          advConfig.serverCertificate = bytes;
        } catch {
          pushLog("warn", "  drm: ignoring invalid serverCertificate");
        }
      }
    }
    if (Array.isArray(drm.audioRobustness) && drm.audioRobustness.length > 0) {
      advConfig.audioRobustness = drm.audioRobustness;
    }
    if (Object.keys(advConfig).length > 0) {
      advanced[keySystem] = advConfig;
    }

    player.configure({
      drm: { servers, advanced },
      manifest: { dash: { keySystemsByURI } },
    });
  }

  // ---------------------------------------------------------------------------
  // Network request/response filters
  // ---------------------------------------------------------------------------

  function installNetworkFilters(player) {
    const net = player.getNetworkingEngine();
    if (!net) return;

    const RequestType = shaka.net.NetworkingEngine.RequestType;
    const TYPE_NAMES = {};
    TYPE_NAMES[RequestType.MANIFEST] = "MANIFEST";
    TYPE_NAMES[RequestType.SEGMENT] = "SEGMENT";
    TYPE_NAMES[RequestType.LICENSE] = "LICENSE";
    TYPE_NAMES[RequestType.APP] = "APP";
    TYPE_NAMES[RequestType.TIMING] = "TIMING";
    TYPE_NAMES[RequestType.SERVER_CERTIFICATE] = "SERVER_CERT";
    TYPE_NAMES[RequestType.KEY] = "KEY";
    TYPE_NAMES[RequestType.ADS] = "ADS";
    TYPE_NAMES[RequestType.CONTENT_STEERING] = "STEERING";

    net.registerRequestFilter(function (type, request) {
      if (type === RequestType.SEGMENT) {
        Object.assign(request.headers, app.streamHeaders);
        return;
      }
      const typeName = TYPE_NAMES[type] || String(type);
      const uri = Array.isArray(request.uris) ? request.uris[0] : "?";
      const bodyLen = request.body ? request.body.byteLength : 0;
      const headers = {};
      if (request.headers) {
        for (const [k, v] of Object.entries(request.headers)) {
          headers[k] = v;
        }
      }
      pushLog("net", ">> " + typeName + " " + uri + " (" + bodyLen + "B)", {
        method: request.method || "GET",
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        bodyLength: bodyLen,
      });
    });

    net.registerResponseFilter(function (type, response) {
      if (type === RequestType.SEGMENT) return;
      const typeName = TYPE_NAMES[type] || String(type);
      const dataLen = response.data ? response.data.byteLength : 0;
      const redirected = response.originalUri !== response.uri;
      pushLog("net", "<< " + typeName + " " + (response.status || "?") + " " + response.uri + " (" + dataLen + "B)" + (redirected ? " (redirect)" : ""));
    });
  }

  // ---------------------------------------------------------------------------
  // Player lifecycle
  // ---------------------------------------------------------------------------

  // Headers the stream's CDN requires on segment requests. Browsers do not let a
  // page reliably set User-Agent, and trying can fail the CORS preflight.
  function segmentHeaders(stream) {
    const entries = Object.entries((stream && stream.headers) || {});
    const allowed = entries.filter(([name]) => name.toLowerCase() !== "user-agent");
    if (allowed.length < entries.length) {
      pushLog("info", "  headers: this browser player cannot send the stream's User-Agent");
    }
    return Object.fromEntries(allowed);
  }

  // Queue a LOAD/STOP job, interrupting the one that is running.
  function runLifecycle(job) {
    app.generation += 1;
    const generation = app.generation;
    app.mediaReady = false;
    if (app.rejectLoad !== null) app.rejectLoad(new Error("Superseded by a newer command."));
    videoEl.pause(); // Rejects a pending play().
    const run = app.lifecycle.then(() => job(() => generation !== app.generation));
    app.lifecycle = run.catch((error) => {
      pushLog("err", "Lifecycle job failed: " + errorMessage(error));
    });
    return run;
  }

  // Tear down the element's media and report `sessionId` idle, unless a newer
  // LOAD already reuses that session.
  async function stopPlayback(sessionId, loadId, idleReason) {
    if (app.player !== null) {
      try {
        await app.player.unload();
      } catch {
        // ignore unload errors during teardown
      }
    }

    videoEl.pause();
    videoEl.controls = false;
    clearAutoplayMute();
    videoEl.removeAttribute("src");
    videoEl.load();
    app.lastStateKey = "";
    resetTrackControls();

    if (sessionId !== null && sessionId !== app.activeSessionId) {
      sendStateReport(sessionId, "IDLE", idleReason, true, loadId);
    }
  }

  // Whether a segment request of a live stream failed, which may succeed later.
  function isLiveSegmentFailure(player, error) {
    const { BAD_HTTP_STATUS, HTTP_ERROR, TIMEOUT } = shaka.util.Error.Code;
    return player.isLive() && [BAD_HTTP_STATUS, HTTP_ERROR, TIMEOUT].includes(error?.code);
  }

  // Shaka stops streaming after a failed segment request unless told to go on.
  function retryLiveStream(player, error) {
    if (!app.mediaReady || !isLiveSegmentFailure(player, error)) return;
    const now = Date.now();
    const position = videoEl.currentTime;
    if (app.liveFailure === null || videoEl.paused || app.liveFailure.position !== position) {
      app.liveFailure = { since: now, position };
    }
    if (now - app.liveFailure.since < LIVE_FAILURE_LIMIT_MS) {
      player.retryStreaming();
      return;
    }
    failSession(app.activeSessionId, "SHAKA_" + String(error.code), formatShakaError(error));
  }

  async function ensurePlayer() {
    if (app.player !== null) return app.player;

    shaka.polyfill.installAll();
    if (!shaka.Player.isBrowserSupported()) {
      throw new Error("This browser does not support required media APIs.");
    }

    const player = new shaka.Player();
    await player.attach(videoEl);

    player.addEventListener("error", (event) => {
      const detail = event && event.detail ? event.detail : null;
      const formatted = formatShakaError(detail);
      pushLog("err", "Shaka error: " + formatted, detail);
      // Shaka keeps retrying after a recoverable error.
      if (detail && detail.severity === shaka.util.Error.Severity.RECOVERABLE) return;
      if (app.rejectLoad !== null) {
        app.rejectLoad(detail);
        return;
      }
      if (app.activeSessionId === null || !app.mediaReady) return;
      // Shaka calls `failureCallback` next.
      if (isLiveSegmentFailure(player, detail)) return;
      const code = detail && typeof detail.code === "number" ? detail.code : "unknown";
      failSession(app.activeSessionId, "SHAKA_" + String(code), formatted);
    });
    player.configure({
      streaming: { failureCallback: (error) => retryLiveStream(player, error) },
    });
    for (const eventName of [
      "trackschanged",
      "variantchanged",
      "textchanged",
      "texttrackvisibility",
    ]) {
      player.addEventListener(eventName, refreshTrackControls);
    }

    installNetworkFilters(player);
    app.player = player;
    return player;
  }

  // ---------------------------------------------------------------------------
  // Load handler
  // ---------------------------------------------------------------------------

  function handleLoad(command) {
    const previousSessionId = app.activeSessionId;
    const previousLoadId = app.activeLoadId;
    app.activeSessionId = command.sessionId;
    app.activeLoadId = command.loadId;
    app.loading = true;
    app.startTime =
      command.media && Number.isFinite(command.media.startTime) ? command.media.startTime : 0;
    app.shouldPlay = !command.media || command.media.autoplay !== false;
    app.seekWhenLoaded = null;
    app.playbackRate =
      command.media && isValidPlaybackRate(command.media.playbackRate)
        ? command.media.playbackRate
        : 1;
    return runLifecycle(async (superseded) => {
      if (previousSessionId !== null && previousSessionId !== command.sessionId) {
        await stopPlayback(previousSessionId, previousLoadId, "INTERRUPTED");
      }
      if (superseded()) return;
      try {
        await loadMedia(command, superseded);
      } catch (error) {
        if (superseded()) return;
        const message = errorMessage(error);
        pushLog("err", "Load failed: " + message);
        failSession(command.sessionId, "PLAYBACK_LOAD_FAILED", message);
      }
    });
  }

  // Load one stream, failing also on a fatal error event or an interruption.
  async function loadStream(player, stream, url, startTime) {
    app.streamHeaders = segmentHeaders(stream);
    const failed = new Promise((_, reject) => {
      app.rejectLoad = reject;
    });
    try {
      await Promise.race([player.load(url, startTime, stream.contentType || undefined), failed]);
    } finally {
      app.rejectLoad = null;
    }
  }

  async function loadMedia(command, superseded) {
    const media = command.media;
    const streams = media && Array.isArray(media.streams) ? media.streams : [];
    const firstUrl = streams[0] && typeof streams[0].url === "string" ? streams[0].url : "";
    if (!firstUrl) {
      pushLog("err", "Load rejected: no stream URL in command", command);
      failSession(
        command.sessionId,
        "PLAYBACK_INVALID_LOAD",
        streams.length === 0 ? "Missing streams in load command." : "First stream has no URL.",
      );
      return;
    }

    app.lastStateKey = "";
    clearAutoplayMute();
    videoEl.controls = true;
    sessionEl.textContent = command.sessionId;
    titleEl.textContent = media.title || firstUrl;
    subtitleEl.textContent = media.subtitle || streams[0].contentType || firstUrl;

    const player = await ensurePlayer();
    if (superseded()) return;
    sendStateReport(command.sessionId, "BUFFERING", null, true);
    // A live stream without a start position starts at the live edge, which
    // Shaka picks only when given no start time.
    const startTime = media.streamType === "LIVE" && app.startTime <= 0 ? null : app.startTime;
    // A quality picked for the previous item turned adaptation off.
    player.configure({ abr: { enabled: true } });

    pushLog("info", "Loading " + streams.length + " stream(s), startTime=" + startTime);

    let loaded = false;
    let lastErrorMessage = "No stream candidates could be loaded.";

    for (let i = 0; i < streams.length; i += 1) {
      const stream = streams[i];
      if (!stream || typeof stream.url !== "string" || !stream.url) continue;
      const drm = stream.drm || null;

      pushLog("info", "Stream " + (i + 1) + "/" + streams.length + ": " + (stream.contentType || "(no mime)"), {
        contentType: stream.contentType,
        drmSystem: drm && typeof drm.system === "string" ? drm.system : null,
      });

      configureDrm(player, drm, command.sessionId);
      try {
        // First end the previous item's segment requests: the request filter would
        // give them the headers of this one.
        await player.unload();
        if (superseded()) return;
        app.positionKnown = false;
        await loadStream(player, stream, bridgeUrl(stream.url, command.sessionId), startTime);
        if (superseded()) return;
        pushLog("info", "Stream " + (i + 1) + " loaded OK");
        loaded = true;
        break;
      } catch (error) {
        if (superseded()) return;
        const detail = error && typeof error === "object" && "code" in error ? error : null;
        if (detail) {
          lastErrorMessage = formatShakaError(detail);
          pushLog("err", "Stream " + (i + 1) + " failed: " + lastErrorMessage, detail);
        } else {
          lastErrorMessage = errorMessage(error);
          pushLog("err", "Stream " + (i + 1) + " failed: " + lastErrorMessage);
        }
      }
    }

    if (!loaded) throw new Error(lastErrorMessage);

    app.loading = false;
    app.mediaReady = true;
    app.liveFailure = null;
    refreshTrackControls();
    enforceFixedVolume();
    videoEl.playbackRate = app.playbackRate;
    applyHeldSeek();

    const started = app.shouldPlay && (await safePlay(command.sessionId));
    if (superseded() || !app.mediaReady) return;
    // Not started, but not paused: a newer PLAY is still starting it.
    if (started || !videoEl.paused) sendCurrentState(true);
    else sendStateReport(command.sessionId, "PAUSED", null, true);
    sendVolumeReport();
  }

  function handleStop(sessionId) {
    const loadId = app.activeLoadId;
    app.activeSessionId = null;
    app.loading = false;
    app.shouldPlay = false;
    app.seekWhenLoaded = null;
    app.positionKnown = false;
    return runLifecycle(async () => {
      await stopPlayback(sessionId, loadId, "CANCELLED");
      if (app.activeSessionId === null) resetSessionUi();
    });
  }

  // ---------------------------------------------------------------------------
  // Command dispatch
  // ---------------------------------------------------------------------------

  async function handleCommand(command) {
    if (!command || typeof command.type !== "string") return;

    switch (command.type) {
      case "settingsSnapshot":
        pushLog(
          "ws-recv",
          "<< settingsSnapshot (" + (Array.isArray(command.apps) ? command.apps.length : 0) + " apps)",
        );
        try {
          replaceSettingsSnapshot(command);
        } catch (error) {
          pushLog("err", errorMessage(error));
        }
        break;
      case "settingsUpdateResult":
        pushLog(
          "ws-recv",
          "<< settingsUpdateResult " + String(command.status || "unknown"),
        );
        try {
          applySettingsResult(command);
        } catch (error) {
          pushLog("err", errorMessage(error));
        }
        break;
      case "load":
        pushLog("ws-recv", "<< load", {
          type: command.type,
          sessionId: command.sessionId,
          streamCount:
            command.media && Array.isArray(command.media.streams) ? command.media.streams.length : 0,
        });
        await handleLoad(command);
        break;
      case "play":
        pushLog("ws-recv", "<< play", command);
        if (command.sessionId !== app.activeSessionId) return;
        app.shouldPlay = true;
        if (app.loading) {
          sendStateReport(command.sessionId, "BUFFERING", null, true);
          return;
        }
        if (!app.mediaReady) return;
        await safePlay(command.sessionId);
        if (command.sessionId === app.activeSessionId) sendCurrentState(true);
        break;
      case "pause":
        pushLog("ws-recv", "<< pause", command);
        if (command.sessionId !== app.activeSessionId) return;
        if (!app.loading && !app.mediaReady) return;
        app.shouldPlay = false;
        videoEl.pause();
        sendStateReport(command.sessionId, "PAUSED", null, true);
        break;
      case "seek":
        pushLog("ws-recv", "<< seek position=" + command.position, command);
        if (command.sessionId !== app.activeSessionId) return;
        if (!app.loading && !app.mediaReady) return;
        if (Number.isFinite(command.position)) {
          if (isOpening()) app.seekWhenLoaded = command.position;
          else seekElement(command.position);
        }
        if (app.loading) sendStateReport(command.sessionId, "BUFFERING", null, true);
        else sendCurrentState(true);
        break;
      case "stop":
        pushLog("ws-recv", "<< stop", command);
        if (command.sessionId !== app.activeSessionId) return;
        await handleStop(command.sessionId);
        break;
      case "volume":
        pushLog("ws-recv", "<< volume level=" + command.level + " muted=" + command.muted, command);
        if (command.sessionId !== app.activeSessionId) return;
        if (pageConfig.fixedVolume) {
          enforceFixedVolume();
          return;
        }
        // The receiver repeats the mute state with every level change, so guess who
        // muted: a mute without a level change is probably a sender's choice. At
        // full volume it is probably a volume-up key, which changes nothing there.
        if (Math.abs(command.level - videoEl.volume) < VOLUME_EPSILON && command.level < 1) {
          app.autoplayMuted = false;
        }
        if (Number.isFinite(command.level)) {
          videoEl.volume = Math.max(0, Math.min(1, command.level));
        }
        videoEl.muted = Boolean(command.muted);
        sendCurrentState(true);
        // Confirm the command, even if nothing changed.
        sendVolumeReport();
        break;
      case "playbackrate":
        pushLog("ws-recv", "<< playbackrate rate=" + command.rate, command);
        if (command.sessionId !== app.activeSessionId) return;
        if (isValidPlaybackRate(command.rate)) {
          app.playbackRate = command.rate;
          if (app.mediaReady) videoEl.playbackRate = command.rate;
        }
        sendCurrentState(true);
        break;
      case "updatetitle":
        pushLog("ws-recv", "<< updatetitle", command);
        if (command.sessionId !== app.activeSessionId) return;
        if (typeof command.title === "string" && command.title.trim()) {
          titleEl.textContent = command.title.trim();
        }
        break;
      default:
        pushLog("ws-recv", "<< " + command.type + " (unhandled)", command);
        break;
    }
  }

  // ---------------------------------------------------------------------------
  // WebSocket connection
  // ---------------------------------------------------------------------------

  function connectWebSocket() {
    const url = wsUrl();
    const socket = new WebSocket(url);
    app.ws = socket;
    setConnected(false);

    socket.addEventListener("open", () => {
      pushLog("info", "WebSocket connected: " + url);
      try {
        socket.send(JSON.stringify(buildRegisterFrame()));
      } catch (err) {
        pushLog("err", "Failed to send register frame: " + err);
      }
      setConnected(true);
    });

    socket.addEventListener("message", (event) => {
      if (typeof event.data !== "string") return;
      try {
        const command = JSON.parse(event.data);
        void handleCommand(command).catch((error) => {
          pushLog("err", "Command failed: " + errorMessage(error));
        });
      } catch {
        pushLog("err", "Malformed WS payload: " + event.data.slice(0, 200));
      }
    });

    socket.addEventListener("error", () => {
      socket.close();
    });

    socket.addEventListener("close", (event) => {
      if (app.ws === socket) app.ws = null;
      setConnected(false);
      // The receiver that owned the session is gone, so no sender could stop it.
      if (app.activeSessionId !== null) void handleStop(app.activeSessionId);
      if (event.code === CLOSE_CODE_SUPERSEDED) {
        // Reconnecting would evict the tab that took over, which would do the
        // same in turn.
        pushLog("err", "Another tab took over this player. Reload this page to use it here.");
        // A queued or running stop writes these texts too.
        void app.lifecycle.then(() => {
          titleEl.textContent = "Player active in another tab";
          subtitleEl.textContent = "Reload this page to use it here.";
        });
        return;
      }
      if (event.code === CLOSE_CODE_REJECTED) {
        const reason = event.reason || "Player registration rejected";
        pushLog("err", reason);
        void app.lifecycle.then(() => {
          titleEl.textContent = reason;
          subtitleEl.textContent = "Check receiver configuration and reload.";
        });
        return;
      }
      pushLog("info", "WebSocket disconnected, reconnecting in 1.5s...");

      if (app.reconnectTimer !== null) return;
      app.reconnectTimer = window.setTimeout(() => {
        app.reconnectTimer = null;
        connectWebSocket();
      }, 1500);
    });
  }

  // ---------------------------------------------------------------------------
  // Video element events
  // ---------------------------------------------------------------------------

  function bindVideoEvents() {
    videoEl.addEventListener("loadedmetadata", () => {
      app.positionKnown = true;
      applyHeldSeek();
    });
    videoEl.addEventListener("playing", () => sendCurrentState(true));
    videoEl.addEventListener("volumechange", () => {
      if (!videoEl.muted) app.autoplayMuted = false;
      scheduleVolumeReport();
    });
    videoEl.addEventListener("pause", () => sendCurrentState(true));
    videoEl.addEventListener("waiting", () => sendCurrentState(true));
    videoEl.addEventListener("seeking", () => sendCurrentState(true));
    videoEl.addEventListener("seeked", () => sendCurrentState(true));
    videoEl.addEventListener("ended", () => sendCurrentState(true));
  }

  // ---------------------------------------------------------------------------
  // Initialization
  // ---------------------------------------------------------------------------

  async function init() {
    resetSessionUi();
    enforceFixedVolume();
    bindVideoEvents();

    const isSecure = window.isSecureContext;
    pushLog("info", "Origin: " + window.location.origin + " | secure=" + isSecure + " | " + navigator.userAgent);
    if (!isSecure) {
      pushLog("err", "NOT a secure context -- EME/DRM requires HTTPS or localhost/127.0.0.1");
    }

    try {
      await ensurePlayer();
      pushLog("info", "Shaka " + shaka.Player.version + " initialized");
    } catch (error) {
      const message = errorMessage(error);
      titleEl.textContent = "Player initialization failed";
      subtitleEl.textContent = message;
      pushLog("err", message);
      return;
    }

    try {
      const support = await shaka.Player.probeSupport();
      const drm = support.drm || {};
      const systems = Object.keys(drm);
      if (systems.length === 0) {
        pushLog("err", "DRM support: NONE");
      } else {
        const summary = systems
          .filter(function (ks) { return drm[ks]; })
          .join(", ");
        const unsupported = systems
          .filter(function (ks) { return !drm[ks]; })
          .join(", ");
        app.drmSystems = ["com.widevine.alpha", "org.w3.clearkey"].filter((ks) => drm[ks]);
        pushLog("info", "DRM supported: " + (summary || "none"));
        if (unsupported) pushLog("info", "DRM unavailable: " + unsupported);
      }
    } catch (error) {
      pushLog("err", "DRM probe failed: " + errorMessage(error));
    }

    connectWebSocket();
    window.setInterval(() => sendCurrentState(false), 1000);
    // An idle page sends nothing else, and would never notice that the
    // connection died without a close.
    window.setInterval(() => {
      if (canSend()) app.ws.send(JSON.stringify({ type: "ping" }));
    }, PING_INTERVAL_MS);
  }

  void init();
})();
