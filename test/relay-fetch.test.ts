import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { publishToRelay, relayFetchUrl } from "../src/hub";
import { RELAY_ALARM_MS, WatchifierHub, relayReconnectDelayMs } from "../src/index";
import { signNostrEvent } from "../src/nip98";
import { PENDING_TTL_MS, type Env } from "../src/types";
import { TOKEN_A, authed, keypair } from "./support";

const RELAY = "wss://nos.lol";

describe("relayFetchUrl", () => {
  it("rewrites a leading ws scheme to http and leaves http alone", () => {
    expect(relayFetchUrl("wss://relay.example/path")).toBe("https://relay.example/path");
    expect(relayFetchUrl("ws://relay.example/path")).toBe("http://relay.example/path");
    expect(relayFetchUrl("https://relay.example/path")).toBe("https://relay.example/path");
    expect(relayFetchUrl("http://relay.example/path")).toBe("http://relay.example/path");
    expect(relayFetchUrl("WSS://Relay.Example/Path?x=1")).toBe("https://Relay.Example/Path?x=1");
    expect(relayFetchUrl("Ws://Relay.Example/Path")).toBe("http://Relay.Example/Path");
  });
});

describe("publishToRelay", () => {
  it("fetches https when Workers rejects a wss upgrade", async () => {
    const sent: string[] = [];
    const listeners = new Map<string, Array<(event: { data: string }) => void>>();
    const ws = {
      accept() {},
      send(data: string) { sent.push(data); },
      close() {},
      addEventListener(type: string, fn: (event: { data: string }) => void) {
        listeners.set(type, [...(listeners.get(type) ?? []), fn]);
      },
    };
    const seen: { href: string; init?: RequestInit }[] = [];
    const event = signNostrEvent({ kind: 1, created_at: 10, tags: [], content: "hi" }, keypair().sk);
    const pending = publishToRelay(RELAY, ["EVENT", event], async (input, init) => {
      const href = String(input);
      seen.push({ href, init });
      rejectWorkersWs(href);
      return { webSocket: ws } as unknown as Response;
    });
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(seen.map((call) => call.href)).toEqual(["https://nos.lol"]);
    expect(seen[0].href.startsWith("https://")).toBe(true);
    expect(seen[0].init).toMatchObject({ headers: { Upgrade: "websocket" } });
    for (const fn of listeners.get("message") ?? []) fn({ data: JSON.stringify(["OK", event.id, true, ""]) });
    await expect(pending).resolves.toEqual(["OK", event.id, true, ""]);
  });
});

describe("openRelay", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("fetches https when Workers rejects a wss upgrade and keeps the wss socket key", async () => {
    const seen: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      const href = String(input);
      seen.push(href);
      rejectWorkersWs(href);
      return {
        webSocket: {
          readyState: WebSocket.OPEN,
          accept() {},
          send() {},
          close() {},
          addEventListener() {},
        },
      } as unknown as Response;
    }));

    const { hub, tasks } = hubDO();
    const patron = keypair();
    const registered = await hub.fetch(authed("https://watch.example/register", "POST", patron.sk, {
      deviceToken: TOKEN_A,
    }));
    expect(registered.status).toBe(200);
    await Promise.all(tasks);

    expect(seen).toEqual(["https://nos.lol"]);
    expect(seen[0].startsWith("https://")).toBe(true);
    const fetchMock = globalThis.fetch as ReturnType<typeof vi.fn>;
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ headers: { Upgrade: "websocket" } });

    fetchMock.mockClear();
    await hub.alarm();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("logs the error name and message with the original wss relay", async () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      rejectWorkersWs(String(input));
      throw new TypeError("relay reset");
    }));

    const { hub, tasks } = hubDO();
    const patron = keypair();
    await hub.fetch(authed("https://watch.example/register", "POST", patron.sk, { deviceToken: TOKEN_A }));
    await Promise.all(tasks);

    expect(spy).toHaveBeenCalledTimes(1);
    expect(JSON.parse(String(spy.mock.calls[0][0]))).toEqual({
      msg: "relay-connect-failed",
      relay: RELAY,
      error: "TypeError: relay reset",
    });
  });

  it("logs a non-Error throw as text", async () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    vi.stubGlobal("fetch", vi.fn(async () => {
      throw "relay down";
    }));

    const { hub, tasks } = hubDO();
    const patron = keypair();
    await hub.fetch(authed("https://watch.example/register", "POST", patron.sk, { deviceToken: TOKEN_A }));
    await Promise.all(tasks);

    expect(JSON.parse(String(spy.mock.calls[0][0]))).toEqual({
      msg: "relay-connect-failed",
      relay: RELAY,
      error: "relay down",
    });
  });
});

/** workerd rejects `ws:`/`wss:` on `fetch()` once `fetch_refuses_unknown_protocols` is on. */
function rejectWorkersWs(href: string): void {
  const protocol = new URL(href).protocol;
  if (protocol === "ws:" || protocol === "wss:") {
    throw new TypeError(
      `Fetch API cannot load: ${href}.\nMake sure you're using http(s):// URLs for WebSocket requests via fetch.`,
    );
  }
}

function hubDO(alarmLog?: number[]): {
  hub: WatchifierHub;
  tasks: Promise<unknown>[];
  rows: Map<string, unknown>;
  clearAlarm: () => void;
} {
  const rows = new Map<string, unknown>();
  const tasks: Promise<unknown>[] = [];
  let alarmAt: number | null = null;
  const storage = {
    get: async (key: string) => rows.get(key),
    put: async (key: string, value: unknown) => { rows.set(key, value); },
    delete: async (key: string) => { rows.delete(key); },
    list: async (options?: { prefix?: string }) => {
      const prefix = options?.prefix ?? "";
      const out = new Map<string, unknown>();
      for (const [key, value] of rows) if (key.startsWith(prefix)) out.set(key, value);
      return out;
    },
    getAlarm: async () => alarmAt,
    setAlarm: async (when: number) => {
      alarmAt = when;
      alarmLog?.push(when);
    },
  };
  const env: Env = {
    WATCHIFIER_HUB: {} as DurableObjectNamespace,
    APNS_KEY_P8: "k",
    APNS_KEY_ID: "id",
    APNS_TEAM_ID: "team",
    NOSTR_RELAYS: RELAY,
  };
  const ctx = {
    storage,
    waitUntil(task: Promise<unknown>) { tasks.push(task); },
  };
  return {
    hub: new WatchifierHub(ctx as unknown as DurableObjectState, env),
    tasks,
    rows,
    clearAlarm: () => { alarmAt = null; },
  };
}

describe("relay alarm", () => {
  afterEach(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("does not schedule an alarm when nothing is registered, and still prunes", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_700_000_000_000);
    const alarms: number[] = [];
    const { hub, tasks, rows } = hubDO(alarms);
    await hub.fetch(new Request("https://watch.example/health"));
    await drain(tasks);
    expect(alarms).toEqual([]);

    rows.set("pending:ab:cd", { event: { id: "cd" }, receivedAt: 1 });
    vi.setSystemTime(1 + PENDING_TTL_MS + 1);
    await hub.alarm();
    expect(rows.has("pending:ab:cd")).toBe(false);
    expect(alarms).toEqual([]);
  });

  it("arms a five minute alarm on the first registration and does not reset it", async () => {
    vi.useFakeTimers();
    const started = 1_700_000_000_000;
    vi.setSystemTime(started);
    const alarms: number[] = [];
    const sockets: ReturnType<typeof fakeSocket>[] = [];
    stubRelayFetch(sockets);
    const { hub, tasks, clearAlarm } = hubDO(alarms);
    const patron = keypair();
    const registered = await hub.fetch(authed("https://watch.example/register", "POST", patron.sk, {
      deviceToken: TOKEN_A,
    }));
    expect(registered.status).toBe(200);
    await drain(tasks);
    expect(sockets).toHaveLength(1);
    expect(alarms).toEqual([started + RELAY_ALARM_MS]);

    vi.setSystemTime(started + 30_000);
    const pending = await hub.fetch(authed("https://watch.example/pending", "GET", patron.sk));
    expect(pending.status).toBe(200);
    await drain(tasks);
    expect(alarms).toEqual([started + RELAY_ALARM_MS]);

    clearAlarm();
    await hub.fetch(authed("https://watch.example/pending", "GET", patron.sk));
    await drain(tasks);
    expect(alarms).toEqual([started + RELAY_ALARM_MS, started + 30_000 + RELAY_ALARM_MS]);
  });

  it("reschedules from alarm() only while a registration exists", async () => {
    vi.useFakeTimers();
    const started = 1_700_000_000_000;
    vi.setSystemTime(started);
    const alarms: number[] = [];
    stubRelayFetch([]);
    const { hub, tasks, rows } = hubDO(alarms);
    const patron = keypair();
    await hub.fetch(authed("https://watch.example/register", "POST", patron.sk, { deviceToken: TOKEN_A }));
    await drain(tasks);

    rows.set(`pending:${patron.pk}:old`, { event: { id: "old" }, receivedAt: started - PENDING_TTL_MS - 1 });
    vi.setSystemTime(started + RELAY_ALARM_MS);
    await hub.alarm();
    expect(rows.has(`pending:${patron.pk}:old`)).toBe(false);
    expect(alarms).toEqual([started + RELAY_ALARM_MS, started + RELAY_ALARM_MS + RELAY_ALARM_MS]);

    await hub.fetch(authed("https://watch.example/register", "DELETE", patron.sk));
    await drain(tasks);
    expect(alarms).toHaveLength(2);
    vi.setSystemTime(started + RELAY_ALARM_MS * 2);
    await hub.alarm();
    expect(alarms).toHaveLength(2);
  });
});

describe("relay reconnect", () => {
  afterEach(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("backs off 1s, 2s, 4s, then caps at 60s, and an open socket at alarm resets it", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_700_000_000_000);
    const sockets: ReturnType<typeof fakeSocket>[] = [];
    stubRelayFetch(sockets);
    const { hub, tasks } = hubDO();
    const patron = keypair();
    await hub.fetch(authed("https://watch.example/register", "POST", patron.sk, { deviceToken: TOKEN_A }));
    await drain(tasks);
    expect(sockets).toHaveLength(1);

    expect(relayReconnectDelayMs(0)).toBe(1_000);
    expect(relayReconnectDelayMs(1)).toBe(2_000);
    expect(relayReconnectDelayMs(2)).toBe(4_000);
    expect(relayReconnectDelayMs(5)).toBe(32_000);
    expect(relayReconnectDelayMs(6)).toBe(60_000);
    expect(relayReconnectDelayMs(7)).toBe(60_000);

    for (let attempt = 0; attempt < 8; attempt++) {
      const delay = relayReconnectDelayMs(attempt);
      const before = sockets.length;
      sockets[sockets.length - 1].emit("close");
      await vi.advanceTimersByTimeAsync(delay - 1);
      await drain(tasks);
      expect(sockets).toHaveLength(before);
      await vi.advanceTimersByTimeAsync(1);
      await drain(tasks);
      expect(sockets).toHaveLength(before + 1);
    }

    await hub.alarm();
    const beforeReset = sockets.length;
    sockets[sockets.length - 1].emit("close");
    await vi.advanceTimersByTimeAsync(999);
    await drain(tasks);
    expect(sockets).toHaveLength(beforeReset);
    await vi.advanceTimersByTimeAsync(1);
    await drain(tasks);
    expect(sockets).toHaveLength(beforeReset + 1);
  });

  it("reconnects once when error and close both fire", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_700_000_000_000);
    const sockets: ReturnType<typeof fakeSocket>[] = [];
    stubRelayFetch(sockets);
    const { hub, tasks } = hubDO();
    const patron = keypair();
    await hub.fetch(authed("https://watch.example/register", "POST", patron.sk, { deviceToken: TOKEN_A }));
    await drain(tasks);
    sockets[0].emit("error");
    sockets[0].emit("close");
    await vi.advanceTimersByTimeAsync(999);
    await drain(tasks);
    expect(sockets).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    await drain(tasks);
    expect(sockets).toHaveLength(2);
  });

  it("does not reconnect after the last registration is removed", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_700_000_000_000);
    const sockets: ReturnType<typeof fakeSocket>[] = [];
    stubRelayFetch(sockets);
    const { hub, tasks } = hubDO();
    const patron = keypair();
    await hub.fetch(authed("https://watch.example/register", "POST", patron.sk, { deviceToken: TOKEN_A }));
    await drain(tasks);
    await hub.fetch(authed("https://watch.example/register", "DELETE", patron.sk));
    await drain(tasks);
    const open = sockets.length;
    sockets[0].emit("close");
    await vi.advanceTimersByTimeAsync(60_000);
    await drain(tasks);
    expect(sockets).toHaveLength(open);
  });

  it("retries a failed connect on the same backoff", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_700_000_000_000);
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    let calls = 0;
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      rejectWorkersWs(String(input));
      calls += 1;
      throw new TypeError("relay reset");
    }));
    const { hub, tasks } = hubDO();
    const patron = keypair();
    await hub.fetch(authed("https://watch.example/register", "POST", patron.sk, { deviceToken: TOKEN_A }));
    await drain(tasks);
    expect(calls).toBe(1);
    expect(spy).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(999);
    await drain(tasks);
    expect(calls).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    await drain(tasks);
    expect(calls).toBe(2);
    await vi.advanceTimersByTimeAsync(2_000);
    await drain(tasks);
    expect(calls).toBe(3);
    expect(JSON.parse(String(spy.mock.calls[2][0])).msg).toBe("relay-connect-failed");
  });
});

function stubRelayFetch(sockets: ReturnType<typeof fakeSocket>[]): void {
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    rejectWorkersWs(String(input));
    const ws = fakeSocket();
    sockets.push(ws);
    return { webSocket: ws } as unknown as Response;
  }));
}

async function drain(tasks: Promise<unknown>[]): Promise<void> {
  let guard = 0;
  while (tasks.length > 0 && guard < 20) {
    guard += 1;
    await Promise.all(tasks.splice(0, tasks.length));
  }
}

function fakeSocket() {
  const listeners = new Map<string, Array<() => void>>();
  const socket = {
    readyState: WebSocket.OPEN,
    accept() {},
    send() {},
    close() {
      socket.readyState = WebSocket.CLOSED;
      socket.emit("close");
    },
    addEventListener(type: string, fn: () => void) {
      listeners.set(type, [...(listeners.get(type) ?? []), fn]);
    },
    emit(type: string) {
      for (const fn of listeners.get(type) ?? []) fn();
    },
  };
  return socket;
}
