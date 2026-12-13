import { afterEach, describe, expect, it, vi } from "vitest";
import { publishToRelay, relayFetchUrl } from "../src/hub";
import { WatchifierHub } from "../src/index";
import { signNostrEvent } from "../src/nip98";
import type { Env } from "../src/types";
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
  afterEach(() => {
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

function hubDO(): { hub: WatchifierHub; tasks: Promise<unknown>[] } {
  const rows = new Map<string, unknown>();
  const tasks: Promise<unknown>[] = [];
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
    setAlarm: async () => {},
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
  return { hub: new WatchifierHub(ctx as unknown as DurableObjectState, env), tasks };
}
