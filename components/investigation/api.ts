"use client";
/*
 * Browser-side access to the investigation APIs. The live client calls the
 * owner-only routes; the demo client replays mocked or recorded snapshots in
 * memory and never touches the network.
 */
import type { RiskAssessment } from "@/lib/risk/engine";
import type { InvestigationView } from "@/lib/investigation/view";
import type { DemoData } from "@/lib/investigation/demo";

export class ApiError extends Error {
  constructor(public code: string) {
    super(code);
  }
}

export type StartOptions = {
  allowUrlSubmission: boolean;
  allowFileUpload: boolean;
};
export type Snapshot = { run: InvestigationView; risk?: RiskAssessment | null };

export type InvestigationApi = {
  mode: "live" | "demo";
  pollMs: number;
  /** With no progress for this long, the run is shown as stalled. */
  stallMs: number;
  start(options: StartOptions): Promise<Snapshot>;
  get(runId: string): Promise<Snapshot>;
  cancel(runId: string): Promise<Snapshot>;
  retry(runId: string): Promise<Snapshot>;
  decide(
    runId: string,
    actionId: string,
    decision: "APPROVED" | "DECLINED",
  ): Promise<Snapshot>;
  setLookups(enabled: boolean): Promise<boolean>;
  risk(emailId: string): Promise<RiskAssessment | null>;
};

const REQUEST_TIMEOUT_MS = 15_000;

async function call<T>(
  path: string,
  init: RequestInit & { json?: unknown } = {},
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const response = await fetch(path, {
      method: init.method ?? "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers: init.json ? { "Content-Type": "application/json" } : undefined,
      body: init.json ? JSON.stringify(init.json) : undefined,
      signal: controller.signal,
    });
    const body = (await response.json().catch(() => null)) as {
      error?: string;
    } | null;
    if (!response.ok)
      throw new ApiError(body?.error ?? "PLAYBOOK_OPERATION_FAILED");
    return body as T;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError(
      controller.signal.aborted ? "REQUEST_TIMEOUT" : "NETWORK_ERROR",
    );
  } finally {
    clearTimeout(timer);
  }
}

export function liveApi(emailId: string): InvestigationApi {
  const get = async (runId: string) => ({
    run: await call<InvestigationView>(`/api/playbook/runs/${runId}`),
  });
  return {
    mode: "live",
    pollMs: 2500,
    stallMs: 120_000,
    async start(options) {
      const { runId } = await call<{ runId: string }>("/api/playbook/runs", {
        method: "POST",
        json: { emailId, ...options },
      });
      return get(runId);
    },
    get,
    async cancel(runId) {
      await call(`/api/playbook/runs/${runId}/cancel`, { method: "POST" });
      return get(runId);
    },
    async retry(runId) {
      await call(`/api/playbook/runs/${runId}/retry`, { method: "POST" });
      return get(runId);
    },
    async decide(runId, actionId, decision) {
      await call(`/api/playbook/runs/${runId}/actions/${actionId}`, {
        method: "POST",
        json: { decision, confirmed: decision === "APPROVED" },
      });
      return get(runId);
    },
    async setLookups(enabled) {
      const result = await call<{ threatIntelLookupsEnabled: boolean }>(
        "/api/playbook/settings",
        { method: "POST", json: { threatIntelLookupsEnabled: enabled } },
      );
      return result.threatIntelLookupsEnabled;
    },
    async risk(id) {
      const result = await call<
        { assessment?: RiskAssessment } & RiskAssessment
      >(`/api/risk/${id}`);
      return result.assessment ?? result;
    },
  };
}

/** In-memory replay of demo snapshots. No network, no model, no services. */
export function demoApi(data: DemoData): InvestigationApi {
  let current: Snapshot = { run: data.run, risk: data.risk };
  let queue = [...data.frames];
  const wait = () => new Promise((resolve) => setTimeout(resolve, 350));
  const stalled = data.scenario === "timeout";
  return {
    mode: "demo",
    pollMs: 1200,
    stallMs: 6000,
    async start() {
      await wait();
      current = { run: data.run, risk: data.risk };
      queue = [...data.frames];
      if (!current.run.active && queue.length) current = queue.shift()!;
      return current;
    },
    async get() {
      if (current.run.active && !stalled && queue.length)
        current = queue.shift()!;
      return current;
    },
    async cancel() {
      await wait();
      current = {
        ...current,
        run: {
          ...current.run,
          status: "CANCELLED",
          active: false,
          currentStage: null,
          stages: current.run.stages.map((stage) =>
            ["RUNNING", "PENDING", "WAITING_RETRY"].includes(stage.status)
              ? { ...stage, status: "CANCELLED" }
              : stage,
          ),
        },
      };
      queue = [];
      return current;
    },
    async retry() {
      await wait();
      if (current.run.status !== "FAILED" || !queue.length)
        throw new ApiError("PLAYBOOK_RUN_NOT_RETRYABLE");
      current = queue.shift()!;
      return current;
    },
    async decide(_runId, actionId, decision) {
      await wait();
      current = {
        ...current,
        run: {
          ...current.run,
          recommendedActions: current.run.recommendedActions.map((action) =>
            action.id === actionId ? { ...action, status: decision } : action,
          ),
        },
      };
      return current;
    },
    async setLookups(enabled) {
      await wait();
      return enabled;
    },
    async risk() {
      return current.risk ?? null;
    },
  };
}
