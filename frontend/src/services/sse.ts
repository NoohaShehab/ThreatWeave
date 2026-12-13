import { API_BASE } from "./api";
import type { SseEvent, SseEventName } from "../types/api";

const MIN_BACKOFF_MS = 1_000;
const MAX_BACKOFF_MS = 30_000;

export interface SseHandlers {
  getToken: () => string | null;
  onEvent: (event: SseEvent) => void;
  onStatus?: (status: "connecting" | "open" | "closed" | "error") => void;
  onReconnect?: () => void;
}

export interface SseConnection {
  stop: () => void;
}

export function connectEventStream(handlers: SseHandlers): SseConnection {
  let stopped = false;
  let attempt = 0;
  let controller: AbortController | null = null;
  let retryTimer: number | null = null;

  const scheduleRetry = () => {
    if (stopped) return;
    const delay = Math.min(
      MIN_BACKOFF_MS * 2 ** attempt,
      MAX_BACKOFF_MS,
    );
    attempt += 1;
    handlers.onStatus?.("closed");
    retryTimer = window.setTimeout(() => {
      void run(true);
    }, delay);
  };

  const run = async (isReconnect: boolean) => {
    if (stopped) return;
    const token = handlers.getToken();
    if (!token) {
      handlers.onStatus?.("closed");
      return;
    }

    controller = new AbortController();
    handlers.onStatus?.("connecting");

    try {
      const response = await fetch(`${API_BASE}/events/stream`, {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "text/event-stream",
        },
        signal: controller.signal,
      });

      if (response.status === 401 || response.status === 403) {
        handlers.onStatus?.("error");
        stopped = true;
        return;
      }

      if (!response.ok || !response.body) {
        throw new Error(`SSE failed with status ${response.status}`);
      }

      handlers.onStatus?.("open");
      if (isReconnect) {
        handlers.onReconnect?.();
      }
      attempt = 0;

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (!stopped) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        let frameEnd = buffer.indexOf("\n\n");
        while (frameEnd !== -1) {
          const frame = buffer.slice(0, frameEnd);
          buffer = buffer.slice(frameEnd + 2);
          const parsed = parseFrame(frame);
          if (parsed) {
            handlers.onEvent(parsed);
          }
          frameEnd = buffer.indexOf("\n\n");
        }
      }

      if (!stopped) {
        scheduleRetry();
      }
    } catch {
      if (!stopped) {
        scheduleRetry();
      }
    }
  };

  void run(false);

  return {
    stop() {
      stopped = true;
      controller?.abort();
      if (retryTimer !== null) {
        window.clearTimeout(retryTimer);
        retryTimer = null;
      }
      handlers.onStatus?.("closed");
    },
  };
}

function parseFrame(frame: string): SseEvent | null {
  let eventName = "message";
  const dataLines: string[] = [];

  for (const rawLine of frame.split("\n")) {
    const line = rawLine.trimEnd();
    if (line.startsWith("event:")) {
      eventName = line.slice("event:".length).trim();
    } else if (line.startsWith("data:")) {
      dataLines.push(line.slice("data:".length).trimStart());
    }
  }

  if (dataLines.length === 0) {
    return null;
  }

  try {
    const data = JSON.parse(dataLines.join("\n")) as Record<string, unknown>;
    return { event: eventName as SseEventName, data };
  } catch {
    return null;
  }
}
