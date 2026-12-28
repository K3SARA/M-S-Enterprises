import { API_BASE_URL, getCustomServerUrl } from './api';
import { getAuthToken } from './authSession';

export interface LiveSyncEvent {
  version: number;
  scope: string;
  method?: string;
  path?: string;
  timestamp: string;
}

function getLiveBaseUrl(): string {
  const custom = getCustomServerUrl();
  if (custom) {
    return `${custom.replace(/\/+$/, '')}/api`;
  }
  return API_BASE_URL;
}

/**
 * Real-time SSE + visibility/reconnect version-check service.
 * Keeps Android (.apk) and Web clients automatically in sync when Admin updates data.
 */
export const LiveSyncService = {
  subscribe(onUpdate: (event: LiveSyncEvent) => void): () => void {
    if (typeof window === 'undefined') {
      return () => {};
    }

    let lastKnownVersion = 0;
    let eventSource: EventSource | null = null;
    let debounceTimer: ReturnType<typeof setTimeout> | null = null;
    let pollTimer: ReturnType<typeof setInterval> | null = null;
    let hiddenCloseTimer: ReturnType<typeof setTimeout> | null = null;
    let isDisposed = false;

    const triggerUpdate = (ev: LiveSyncEvent) => {
      if (isDisposed) return;
      if (ev.version <= lastKnownVersion) return;
      lastKnownVersion = ev.version;

      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        if (!isDisposed) {
          onUpdate(ev);
        }
      }, 450);
    };

    const checkVersionAndSync = async () => {
      if (isDisposed || !navigator.onLine) return;
      try {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 4000);
        const res = await fetch(`${getLiveBaseUrl()}/events/version`, {
          cache: 'no-store',
          signal: controller.signal
        });
        clearTimeout(timeout);
        if (!res.ok) return;
        const data = await res.json();
        if (typeof data?.version === 'number') {
          if (lastKnownVersion === 0) {
            lastKnownVersion = data.version;
          } else if (data.version > lastKnownVersion) {
            triggerUpdate({
              version: data.version,
              scope: 'catchup',
              timestamp: data.timestamp || new Date().toISOString()
            });
          }
        }
      } catch {
        // Ignore transient network errors while offline or switching networks
      }
    };

    const connectStream = () => {
      if (isDisposed || typeof EventSource === 'undefined') return;
      if (eventSource) {
        eventSource.close();
        eventSource = null;
      }

      try {
        const token = getAuthToken();
        if (!token) return; // not logged in online; version polling still works
        const url = `${getLiveBaseUrl()}/events/stream?token=${encodeURIComponent(token)}`;
        eventSource = new EventSource(url);

        eventSource.addEventListener('connected', (e: MessageEvent) => {
          try {
            const data = JSON.parse(e.data);
            if (typeof data?.version === 'number') {
              if (lastKnownVersion === 0) {
                lastKnownVersion = data.version;
              } else if (data.version > lastKnownVersion) {
                triggerUpdate({
                  version: data.version,
                  scope: 'reconnect',
                  timestamp: data.timestamp || new Date().toISOString()
                });
              }
            }
          } catch {
            // Ignore malformed payload
          }
        });

        eventSource.addEventListener('data-updated', (e: MessageEvent) => {
          try {
            const data = JSON.parse(e.data) as LiveSyncEvent;
            if (typeof data?.version === 'number') {
              triggerUpdate(data);
            }
          } catch {
            // Ignore malformed payload
          }
        });
      } catch {
        // EventSource will fall back to visibility/poll check
      }
    };

    // Close the stream when the page has been hidden for a while (tab in the
    // background, phone locked, browser left open overnight). An open stream
    // keeps the server busy, so the host can never put it to sleep. When the page
    // is shown again we reconnect and catch up on anything that changed.
    const HIDDEN_CLOSE_MS = 2 * 60 * 1000;
    const handleVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        if (hiddenCloseTimer) {
          clearTimeout(hiddenCloseTimer);
          hiddenCloseTimer = null;
        }
        checkVersionAndSync();
        if (!eventSource || eventSource.readyState === EventSource.CLOSED) {
          connectStream();
        }
      } else if (!hiddenCloseTimer) {
        hiddenCloseTimer = setTimeout(() => {
          hiddenCloseTimer = null;
          if (document.visibilityState !== 'visible' && eventSource) {
            eventSource.close();
            eventSource = null;
          }
        }, HIDDEN_CLOSE_MS);
      }
    };

    const handleOnline = () => {
      checkVersionAndSync();
      if (document.visibilityState === 'visible') connectStream();
    };

    connectStream();
    document.addEventListener('visibilitychange', handleVisibilityChange);
    window.addEventListener('online', handleOnline);

    // Lightweight 60s fallback check in case a mobile network silently drops idle SSE
    pollTimer = setInterval(() => {
      if (document.visibilityState === 'visible') {
        checkVersionAndSync();
      }
    }, 60000);

    return () => {
      isDisposed = true;
      if (debounceTimer) clearTimeout(debounceTimer);
      if (hiddenCloseTimer) clearTimeout(hiddenCloseTimer);
      if (pollTimer) clearInterval(pollTimer);
      if (eventSource) {
        eventSource.close();
        eventSource = null;
      }
      document.removeEventListener('visibilitychange', handleVisibilityChange);
      window.removeEventListener('online', handleOnline);
    };
  }
};

