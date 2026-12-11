import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';

// Default to same-origin relative `/api/...` routes (routed to the `agent` service by Vercel
// in production / `vercel dev`, and proxied to `127.0.0.1:8000` by Vite during local `vite` dev).
// Can still be overridden with VITE_AGENT_URL when pointing at a standalone local agent.
const AGENT_BASE_URL = (import.meta.env.VITE_AGENT_URL ?? '').replace(/\/+$/, '');

interface AgentContextValue {
  online: boolean;
  checking: boolean;
  lastChecked: string | null;
  agentVersion: string | null;
  agentBaseUrl: string;
  checkNow: () => Promise<boolean>;
  requestAgent: <T>(path: string, init?: RequestInit) => Promise<T>;
}

const AgentContext = createContext<AgentContextValue | undefined>(undefined);

export function AgentProvider({ children }: { children: ReactNode }) {
  const [online, setOnline] = useState(false);
  const [checking, setChecking] = useState(false);
  const [lastChecked, setLastChecked] = useState<string | null>(null);
  const [agentVersion, setAgentVersion] = useState<string | null>(null);
  const mountedRef = useRef(true);

  const checkNow = useCallback(async (): Promise<boolean> => {
    setChecking(true);
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 5000);
    try {
      const res = await fetch(`${AGENT_BASE_URL}/api/health`, {
        method: 'GET',
        signal: controller.signal,
        headers: { Accept: 'application/json' },
      });
      if (!res.ok) {
        if (mountedRef.current) {
          setOnline(false);
          setAgentVersion(null);
          setLastChecked(new Date().toISOString());
        }
        return false;
      }
      const data = (await res.json()) as { status?: string; version?: string };
      if (mountedRef.current) {
        setOnline(data?.status === 'ok' || res.ok);
        setAgentVersion(data?.version ?? '1.0.0');
        setLastChecked(new Date().toISOString());
      }
      return true;
    } catch {
      if (mountedRef.current) {
        setOnline(false);
        setAgentVersion(null);
        setLastChecked(new Date().toISOString());
      }
      return false;
    } finally {
      window.clearTimeout(timer);
      if (mountedRef.current) {
        setChecking(false);
      }
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    // Initial check after preloader settles, plus gentle 45s poll
    const initialTimer = window.setTimeout(() => {
      void checkNow();
    }, 1600);
    const interval = window.setInterval(() => {
      void checkNow();
    }, 45000);

    return () => {
      mountedRef.current = false;
      window.clearTimeout(initialTimer);
      window.clearInterval(interval);
    };
  }, [checkNow]);

  const requestAgent = useCallback(async <T,>(path: string, init?: RequestInit): Promise<T> => {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 12000);
    try {
      const res = await fetch(`${AGENT_BASE_URL}${path}`, {
        ...init,
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          ...(init?.headers ?? {}),
        },
      });
      const json = (await res.json().catch(() => ({}))) as T & { detail?: string; error?: string };
      if (!res.ok) {
        throw new Error(json?.detail || json?.error || `Agent request failed (${res.status})`);
      }
      setOnline(true);
      return json;
    } finally {
      window.clearTimeout(timer);
    }
  }, []);

  return (
    <AgentContext.Provider
      value={{
        online,
        checking,
        lastChecked,
        agentVersion,
        agentBaseUrl: AGENT_BASE_URL,
        checkNow,
        requestAgent,
      }}
    >
      {children}
    </AgentContext.Provider>
  );
}

export function useAgent(): AgentContextValue {
  const ctx = useContext(AgentContext);
  if (!ctx) {
    throw new Error('useAgent must be used inside AgentProvider');
  }
  return ctx;
}
