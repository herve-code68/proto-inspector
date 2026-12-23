/**
 * Extension service worker.
 *
 * Owns `chrome.debugger` attachments and the in-memory capture stores, and is
 * the only place that talks to CDP. The DevTools panel is a thin client over a
 * long-lived port.
 *
 * One session (and therefore one store) exists per inspected tab, so capture
 * can never leak between tabs. All capture state is in memory; if Chrome
 * terminates this worker the state is gone and the panel starts clean.
 */

import { decodeCdpFramePayload } from "../capture/cdp-frames";
import { CaptureStore } from "../capture/store";
import {
  parseFrameErrorEvent,
  parseFrameEvent,
  parseHandshakeRequest,
  parseHandshakeResponse,
  parseWebSocketClosed,
  parseWebSocketCreated,
} from "../capture/targets";
import { bytesToBase64 } from "../shared/bytes";
import type { CapturedFrame, ConnectionInfo } from "../shared/model";
import {
  tabIdFromPortName,
  type CaptureErrorCode,
  type CaptureMode,
  type CaptureStatus,
  type FramePayloadResponse,
  type PanelRequest,
  type SnapshotResponse,
  type WorkerEvent,
  type WorkerResponse,
} from "../shared/protocol";
import { looksLikeProtobuf, summarizeWireFields } from "../protobuf/wire";
import { DEFAULT_SETTINGS, loadSettings, type Settings } from "../storage/settings";
import { PAGE_ACTION_HOOK } from "./page-action-hook";

const CDP_VERSION = "1.3";
const MAX_FRAME_BYTES = 16 * 1024 * 1024;
const CLOCK_DRIFT_TOLERANCE_MS = 60 * 60 * 1000;

interface TabSession {
  readonly tabId: number;
  readonly store: CaptureStore;
  mode: CaptureMode;
  attached: boolean;
  paused: boolean;
  error: string | null;
  errorCode: CaptureErrorCode | null;
  ports: Set<chrome.runtime.Port>;
  nativePort: chrome.runtime.Port | null;
  /** Maps CDP's monotonic seconds to wall-clock ms, pinned on first use. */
  timeAnchor: { monotonicMs: number; wallMs: number } | null;
  pageHookActive: boolean;
  allowAutoActions: boolean;
  pageBindingReady: boolean;
  rootFrameId: string | null;
  pageBindingSessions: Set<string | null>;
  pageContexts: Map<string, { sessionId: string | null; executionContextId: number; frameId: string | null; isDefault: boolean }>;
  pageSnapshots: Map<string, { sessionId: string | null; executionContextId: number; capturedAt: number; title: string; url: string; text: string; controls: Array<{ index: number; kind: string; label: string; value: string; color: string; disabled: boolean }> }>;
  pageActionContexts: Map<string, { origin: string; isTopFrame: boolean; socketCount: number }>;
  latestPageView: Extract<WorkerEvent, { type: "page-view" }> | null;
  latestScreenFrame: Extract<WorkerEvent, { type: "page-screen-frame" }> | null;
  latestPageActionStatus: Extract<WorkerEvent, { type: "page-action-status" }> | null;
  latestRuleObservation: Extract<WorkerEvent, { type: "rule-observation" }> | null;
}

const sessions = new Map<number, TabSession>();
let settings: Settings = DEFAULT_SETTINGS;
let frameCounter = 0;

const settingsReady = loadSettings().then((loaded) => {
  settings = loaded;
  for (const session of sessions.values()) session.store.setRetention(loaded.retentionLimit);
});

/* ------------------------------------------------------------------ */
/* Session lifecycle                                                   */
/* ------------------------------------------------------------------ */

function getSession(tabId: number): TabSession {
  const existing = sessions.get(tabId);
  if (existing) return existing;
  const store = new CaptureStore();
  store.setRetention(settings.retentionLimit);
  const session: TabSession = {
    tabId,
    store,
    mode: "cdp",
    attached: false,
    paused: false,
    error: null,
    errorCode: null,
    ports: new Set(),
    nativePort: null,
    timeAnchor: null,
    pageHookActive: false,
    allowAutoActions: true,
    pageBindingReady: false,
    rootFrameId: null,
    pageBindingSessions: new Set(),
    pageContexts: new Map(),
    pageSnapshots: new Map(),
    pageActionContexts: new Map(),
    latestPageView: null,
    latestScreenFrame: null,
    latestPageActionStatus: null,
    latestRuleObservation: null,
  };
  sessions.set(tabId, session);
  return session;
}

function statusFor(session: TabSession): CaptureStatus {
  return {
    mode: session.mode,
    attached: session.attached,
    tabId: session.tabId,
    paused: session.paused,
    error: session.error,
    errorCode: session.errorCode,
    framesRetained: session.store.frameCount,
    framesDropped: session.store.droppedFrames,
    retentionLimit: session.store.retention,
    pageHookActive: session.pageHookActive,
  };
}

function post(port: chrome.runtime.Port, message: WorkerEvent | WorkerResponse): void {
  try {
    port.postMessage(message);
  } catch {
    // The panel went away between the snapshot and this event.
  }
}

function broadcast(session: TabSession, event: WorkerEvent): void {
  for (const port of session.ports) post(port, event);
}

function broadcastStatus(session: TabSession): void {
  broadcast(session, { type: "status-changed", status: statusFor(session) });
}

/* ------------------------------------------------------------------ */
/* CDP attach / detach                                                 */
/* ------------------------------------------------------------------ */

function describeAttachError(error: unknown): { message: string; code: CaptureErrorCode } {
  const message = error instanceof Error ? error.message : String(error);
  if (/Another debugger is already attached/i.test(message)) {
    return {
      message:
        "Another debugger is already attached to this tab. Close other DevTools sessions for this tab or detach the other tool, then start capture again.",
      code: "attach-conflict",
    };
  }
  if (/Cannot attach|not allowed|chrome:\/\//i.test(message)) {
    return { message: `This tab cannot be inspected: ${message}`, code: "restricted" };
  }
  if (/No tab with given id|No .* with given id/i.test(message)) {
    return { message: "The inspected tab is no longer available.", code: "tab-gone" };
  }
  return { message, code: "attach-failed" };
}

async function startCdp(session: TabSession): Promise<void> {
  await settingsReady;
  if (session.attached) return;
  try {
    await chrome.debugger.attach({ tabId: session.tabId }, CDP_VERSION);
    session.attached = true;
    session.error = null;
    session.errorCode = null;
    try {
      await chrome.debugger.sendCommand({ tabId: session.tabId }, "Network.enable", {});
    } catch (error) {
      const described = describeAttachError(error);
      session.error = `Debugger attached, but the Network domain could not be enabled: ${described.message}`;
      session.errorCode = "network-enable-failed";
    }
    if (session.attached) {
      session.pageBindingReady = false;
      session.pageBindingSessions.clear();
      session.pageContexts.clear();
      session.pageSnapshots.clear();
      session.pageActionContexts.clear();
      publishPageActionStatus(session, null, null);
      try {
        await chrome.debugger.sendCommand({ tabId: session.tabId }, "Target.setAutoAttach", {
          autoAttach: true,
          waitForDebuggerOnStart: false,
          flatten: true,
        });
      } catch {
        // Same-process frames are still inspected through the root target.
      }
      await startPageObserver(session);
    }
    if (session.attached) {
      try {
        await chrome.debugger.sendCommand({ tabId: session.tabId }, "Page.startScreencast", {
          format: "jpeg", quality: 40, maxWidth: 960, maxHeight: 540, everyNthFrame: 5,
        });
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        for (const port of session.ports) post(port, { type: "error", message: `Live screen stream could not start: ${detail}` });
      }
    }
  } catch (error) {
    const described = describeAttachError(error);
    session.attached = false;
    session.error = described.message;
    session.errorCode = described.code;
  }
  broadcastStatus(session);
}

async function stopCdp(session: TabSession): Promise<void> {
  stopNativeMonitor(session);
  if (!session.attached) return;
  await setPageActionEnabled(session, false);
  session.attached = false;
  try {
    await chrome.debugger.sendCommand({ tabId: session.tabId }, "Page.stopScreencast", {});
  } catch { /* Screencast may not have started. */ }
  try {
    await chrome.debugger.detach({ tabId: session.tabId });
  } catch {
    // Already detached (tab closed, DevTools took over) — nothing to do.
  }
  session.pageBindingReady = false;
  session.pageHookActive = false;
  session.pageBindingSessions.clear();
  session.pageContexts.clear();
  session.pageSnapshots.clear();
  session.pageActionContexts.clear();
  publishPageActionStatus(session, null, null);
  broadcastStatus(session);
}

function startNativeMonitor(session: TabSession): void {
  if (session.nativePort) return;
  try {
    const native = chrome.runtime.connectNative("com.proto_inspector.netmon");
    session.nativePort = native;
    native.onMessage.addListener((raw: unknown) => {
      if (!raw || typeof raw !== "object") return;
      const msg = raw as {type?: unknown; event?: unknown; error?: unknown; tlsDecryptionReady?: unknown};
      if (msg.type === "status") {
        broadcast(session, { type: "native-monitor-status", tlsDecryptionReady: msg.tlsDecryptionReady === true });
        return;
      }
      if (msg.type === "event" && msg.event && typeof msg.event === "object") {
        broadcast(session, {type:"network-layer-event", event:msg.event as Extract<WorkerEvent,{type:"network-layer-event"}>["event"]});
      } else if (msg.type === "error" && typeof msg.error === "string") {
        for (const port of session.ports) post(port,{type:"error",message:`Native network monitor: ${msg.error}`});
      }
    });
    native.onDisconnect.addListener(() => {
      session.nativePort = null;
      const error = chrome.runtime.lastError?.message;
      if (error) for (const port of session.ports) post(port,{type:"error",message:`Native network monitor disconnected: ${error}`});
    });
    native.postMessage({type:"start"});
  } catch (error) {
    const detail=error instanceof Error?error.message:String(error);
    for (const port of session.ports) post(port,{type:"error",message:`Native network monitor unavailable: ${detail}`});
  }
}

function stopNativeMonitor(session: TabSession): void {
  const port=session.nativePort; session.nativePort=null;
  if(port) { try { port.disconnect(); } catch { /* already disconnected */ } }
}

const PAGE_OBSERVER = `(() => {
  if (window.__protoInspectorObserver) return;
  window.__protoInspectorObserver = true;
  let queued = false;
  const publish = () => {
    queued = false;
    const visible = e => { const r=e.getBoundingClientRect(),s=getComputedStyle(e); return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none'; };
    const selector='button,a[href],input:not([type=password]):not([type=hidden]),select,textarea,[role=button],[role=link]';
    const nodes=[];
    const visit=root=>{for(const e of root.querySelectorAll(selector)){nodes.push(e);if(e.shadowRoot)visit(e.shadowRoot)}};
    visit(document);
    const visibleNodes=nodes.filter(visible).slice(0,60);
    const controls = visibleNodes.map((e,index)=>({index,kind:e.tagName.toLowerCase(),label:(e.innerText||e.getAttribute('aria-label')||e.getAttribute('placeholder')||e.name||e.type||'control').trim().slice(0,120),value:('value'in e&&!['password','file'].includes(e.type)?String(e.value).slice(0,200):''),color:getComputedStyle(e).backgroundColor,disabled:!!e.disabled||e.getAttribute('aria-disabled')==='true'}));
    const data={title:document.title,url:location.href,text:(document.body?.innerText||'').slice(0,1200),controls};
    window.protoInspectorPageView(JSON.stringify(data));
  };
  const schedule=()=>{if(!queued){queued=true;queueMicrotask(publish)}};
  new MutationObserver(schedule).observe(document,{subtree:true,childList:true,characterData:true,attributes:true});
  // Publish on page changes instead of polling. The initial snapshot is
  // published below; subsequent snapshots are queued by MutationObserver.
  schedule();
})()`;

async function startPageObserver(session: TabSession): Promise<void> {
  try {
    await chrome.debugger.sendCommand({ tabId: session.tabId }, "Page.enable", {});
    const frameTree = await chrome.debugger.sendCommand({ tabId: session.tabId }, "Page.getFrameTree", {}) as {
      frameTree?: { frame?: { id?: string } };
    };
    session.rootFrameId = frameTree.frameTree?.frame?.id ?? null;
    await initializePageTarget(session, null);
  } catch (error) {
    const detail=error instanceof Error?error.message:String(error);
    for (const port of session.ports) post(port,{type:"error",message:`Live page view could not start: ${detail}`});
  }
}

function contextKey(sessionId: string | null, executionContextId: number): string {
  return `${sessionId ?? "root"}:${executionContextId}`;
}

async function initializePageTarget(session: TabSession, sessionId: string | null): Promise<void> {
  const target = { tabId: session.tabId, ...(sessionId ? { sessionId } : {}) };
  try {
    await chrome.debugger.sendCommand(target, "Page.enable", {});
    if (sessionId === null) {
      const frameTree = await chrome.debugger.sendCommand(target, "Page.getFrameTree", {}) as {
        frameTree?: { frame?: { id?: string } };
      };
      session.rootFrameId = frameTree.frameTree?.frame?.id ?? null;
    }
    await chrome.debugger.sendCommand(target, "Network.enable", {});
    await chrome.debugger.sendCommand(target, "Runtime.enable", {});
    await chrome.debugger.sendCommand(target, "Runtime.addBinding", { name: "protoInspectorPageView" });
    await chrome.debugger.sendCommand(target, "Runtime.addBinding", { name: "protoInspectorFastAction" });
    await chrome.debugger.sendCommand(target, "Page.addScriptToEvaluateOnNewDocument", {
      source: PAGE_ACTION_HOOK,
    });
    session.pageBindingSessions.add(sessionId);
    session.pageBindingReady = true;
    session.pageHookActive = true;
    for (const context of session.pageContexts.values()) {
      if (context.sessionId === sessionId && context.isDefault) {
        void injectPageObserver(session, sessionId, context.executionContextId);
      }
    }
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    for (const port of session.ports) post(port, { type: "error", message: `Live page view could not start: ${detail}` });
  }
}

/**
 * WebSocket traffic created inside a worker belongs to that worker's CDP
 * target, not the tab or iframe target. Enable Network on the worker session
 * so the existing read-only frame pipeline can observe it as well.
 */
async function initializeWorkerTarget(session: TabSession, sessionId: string): Promise<void> {
  const target = { tabId: session.tabId, sessionId };
  try {
    await chrome.debugger.sendCommand(target, "Network.enable", {});
    await chrome.debugger.sendCommand(target, "Target.setAutoAttach", {
      autoAttach: true,
      waitForDebuggerOnStart: false,
      flatten: true,
    });
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    for (const port of session.ports) {
      post(port, { type: "error", message: `Worker WebSocket capture could not start: ${detail}` });
    }
  }
}

async function injectPageObserver(session: TabSession, sessionId: string | null, executionContextId: number): Promise<void> {
  const key = contextKey(sessionId, executionContextId);
  try {
    await chrome.debugger.sendCommand({ tabId: session.tabId, ...(sessionId ? { sessionId } : {}) }, "Runtime.evaluate", {
      expression: `${PAGE_ACTION_HOOK};${PAGE_OBSERVER};window.__protoInspectorFastActionEnabled = ${session.allowAutoActions && !session.paused};`,
      contextId: executionContextId,
    });
  } catch (error) {
    if (session.pageContexts.get(key)?.executionContextId !== executionContextId) return;
    const detail = error instanceof Error ? error.message : String(error);
    for (const port of session.ports) {
      post(port, { type: "error", message: `Page-side WebSocket hook could not be installed: ${detail}` });
    }
  }
}

async function setPageActionEnabled(session: TabSession, enabled: boolean): Promise<void> {
  if (!session.attached) return;
  await Promise.all([...session.pageContexts.entries()]
    .filter(([, context]) => context.isDefault)
    .map(async ([key, context]) => {
      try {
        await chrome.debugger.sendCommand(
          { tabId: session.tabId, ...(context.sessionId ? { sessionId: context.sessionId } : {}) },
          "Runtime.evaluate",
          {
            expression: `window.__protoInspectorFastActionEnabled = ${enabled};`,
            contextId: context.executionContextId,
          },
        );
      } catch (error) {
        if (session.pageContexts.get(key)?.executionContextId !== context.executionContextId) return;
        const detail = error instanceof Error ? error.message : String(error);
        for (const port of session.ports) {
          post(port, { type: "error", message: `Page-side action state could not be updated: ${detail}` });
        }
      }
    }));
}

function broadcastPageView(session: TabSession): void {
  const snapshots = [...session.pageSnapshots.entries()];
  if (snapshots.length === 0) {
    const pageView: Extract<WorkerEvent, { type: "page-view" }> = {
      type: "page-view", capturedAt: Date.now(), title: "", url: "", visibleText: "", controls: [],
    };
    session.latestPageView = pageView;
    broadcast(session, pageView);
    return;
  }
  const root = snapshots.find(([, page]) => page.sessionId === null && session.pageContexts.get(contextKey(null, page.executionContextId))?.frameId === session.rootFrameId);
  const title = root?.[1].title ?? snapshots[0]?.[1].title ?? "";
  const url = root?.[1].url ?? snapshots[0]?.[1].url ?? "";
  const visibleText = snapshots.map(([, page]) => page.text).filter(Boolean).join("\n\n").slice(0, 20_000);
  const controls = snapshots.flatMap(([, page]) => page.controls.map((control) => ({
    ...control,
    sessionId: page.sessionId,
    executionContextId: page.executionContextId,
  }))).slice(0, 100);
  const pageView: Extract<WorkerEvent, { type: "page-view" }> = {
    type: "page-view", capturedAt: Date.now(), title, url, visibleText, controls,
  };
  session.latestPageView = pageView;
  broadcast(session, pageView);
}

function sendLatestPageState(port: chrome.runtime.Port, session: TabSession): void {
  if (session.latestPageView) post(port, session.latestPageView);
  if (session.latestScreenFrame) post(port, session.latestScreenFrame);
  if (session.latestPageActionStatus) post(port, session.latestPageActionStatus);
  if (session.latestRuleObservation) post(port, session.latestRuleObservation);
}

function publishPageActionStatus(
  session: TabSession,
  latestOrigin: string | null,
  latestFrameIsTop: boolean | null,
): void {
  const contexts = [...session.pageActionContexts.values()];
  const status: Extract<WorkerEvent, { type: "page-action-status" }> = {
    type: "page-action-status",
    capturedAt: Date.now(),
    frameCount: contexts.length,
    socketCount: contexts.reduce((total, context) => total + context.socketCount, 0),
    topLevelSocketCount: contexts
      .filter((context) => context.isTopFrame)
      .reduce((total, context) => total + context.socketCount, 0),
    embeddedSocketCount: contexts
      .filter((context) => !context.isTopFrame)
      .reduce((total, context) => total + context.socketCount, 0),
    latestOrigin,
    latestFrameIsTop,
  };
  session.latestPageActionStatus = status;
  broadcast(session, status);
}

chrome.debugger.onDetach.addListener((source, reason) => {
      if (typeof source.tabId !== "number") return;
  const session = sessions.get(source.tabId);
  if (!session) return;
  session.attached = false;
  session.pageBindingReady = false;
  session.pageHookActive = false;
  session.pageBindingSessions.clear();
  session.pageContexts.clear();
  session.pageSnapshots.clear();
  session.pageActionContexts.clear();
  publishPageActionStatus(session, null, null);
  broadcastPageView(session);
  if (reason === "target_closed") {
    session.error = "The inspected tab was closed.";
    session.errorCode = "tab-gone";
  } else {
    session.error = `Debugger detached (${String(reason)}). Start capture again to reattach.`;
    session.errorCode = "detached";
  }
  broadcastStatus(session);
});

chrome.debugger.onEvent.addListener((source, method, params) => {
  if (typeof source.tabId !== "number") return;
  const session = sessions.get(source.tabId);
  if (!session || !session.attached) return;
      handleCdpEvent(session, source, method, params);
});

/* ------------------------------------------------------------------ */
/* CDP event handling                                                  */
/* ------------------------------------------------------------------ */

function handleCdpEvent(session: TabSession, source: chrome.debugger.DebuggerSession, method: string, params: unknown): void {
  const scopedRequestId = (requestId: string): string => source.sessionId ? `${source.sessionId}:${requestId}` : requestId;
  switch (method) {
    case "Target.attachedToTarget": {
      const event = params as { sessionId?: unknown; targetInfo?: { type?: unknown } };
      if (typeof event.sessionId !== "string") return;
      const targetType = String(event.targetInfo?.type);
      if (["worker", "shared_worker", "service_worker"].includes(targetType)) {
        void initializeWorkerTarget(session, event.sessionId);
        return;
      }
      if (!["iframe", "page"].includes(targetType)) return;
      void chrome.debugger.sendCommand({ tabId: session.tabId, sessionId: event.sessionId }, "Target.setAutoAttach", {
        autoAttach: true,
        waitForDebuggerOnStart: false,
        flatten: true,
      }).catch(() => {});
      void initializePageTarget(session, event.sessionId);
      return;
    }
    case "Target.detachedFromTarget": {
      const detachedSessionId = (params as { sessionId?: unknown }).sessionId;
      if (typeof detachedSessionId !== "string") return;
      session.pageBindingSessions.delete(detachedSessionId);
      for (const [key, context] of session.pageContexts) {
        if (context.sessionId === detachedSessionId) {
          session.pageContexts.delete(key);
          session.pageSnapshots.delete(key);
          session.pageActionContexts.delete(key);
        }
      }
      const latest = [...session.pageActionContexts.values()].at(-1);
      publishPageActionStatus(session, latest?.origin ?? null, latest?.isTopFrame ?? null);
      broadcastPageView(session);
      return;
    }
    case "Runtime.executionContextCreated": {
      const event = params as { context?: { id?: unknown; auxData?: { frameId?: unknown; isDefault?: unknown } } };
      const contextId = event.context?.id;
      if (typeof contextId !== "number") return;
      const frameId = typeof event.context?.auxData?.frameId === "string" ? event.context.auxData.frameId : null;
      const isDefault = event.context?.auxData?.isDefault === true;
      const sessionId = source.sessionId ?? null;
      const key = contextKey(sessionId, contextId);
      session.pageContexts.set(key, { sessionId, executionContextId: contextId, frameId, isDefault });
      if (session.pageBindingSessions.has(sessionId) && isDefault) void injectPageObserver(session, sessionId, contextId);
      return;
    }
    case "Runtime.executionContextDestroyed": {
      const contextId = (params as { executionContextId?: unknown }).executionContextId;
      if (typeof contextId !== "number") return;
      const key = contextKey(source.sessionId ?? null, contextId);
      session.pageContexts.delete(key);
      session.pageSnapshots.delete(key);
      session.pageActionContexts.delete(key);
      const latest = [...session.pageActionContexts.values()].at(-1);
      publishPageActionStatus(session, latest?.origin ?? null, latest?.isTopFrame ?? null);
      broadcastPageView(session);
      return;
    }
    case "Runtime.executionContextsCleared": {
      const sessionId = source.sessionId ?? null;
      for (const [key, context] of session.pageContexts) {
        if (context.sessionId === sessionId) {
          session.pageContexts.delete(key);
          session.pageSnapshots.delete(key);
          session.pageActionContexts.delete(key);
        }
      }
      const latest = [...session.pageActionContexts.values()].at(-1);
      publishPageActionStatus(session, latest?.origin ?? null, latest?.isTopFrame ?? null);
      broadcastPageView(session);
      return;
    }
    case "Page.screencastFrame": {
      const frame = params as { data?: unknown; sessionId?: unknown };
      if (typeof frame.sessionId === "number") {
        void chrome.debugger.sendCommand(source, "Page.screencastFrameAck", {sessionId:frame.sessionId}).catch(()=>{});
      }
      if (typeof frame.data === "string" && session.ports.size) {
        const screenFrame: Extract<WorkerEvent, { type: "page-screen-frame" }> = {
          type: "page-screen-frame",
          dataUrl: `data:image/jpeg;base64,${frame.data}`,
          capturedAt: Date.now(),
        };
        session.latestScreenFrame = screenFrame;
        broadcast(session, screenFrame);
      }
      return;
    }
    case "Runtime.bindingCalled": {
      const event=params as {name?:unknown;payload?:unknown;executionContextId?:unknown};
      if (typeof event.payload !== "string" || event.payload.length > 100_000) return;
      if(typeof event.executionContextId!=="number")return;
      const executionContextId = event.executionContextId;
      const targetSessionId = source.sessionId ?? null;
      const key = contextKey(targetSessionId, executionContextId);
      const context = session.pageContexts.get(key);
      if (!context?.isDefault) return;
      if (event.name === "protoInspectorFastAction") {
        try {
          const data = JSON.parse(event.payload) as {
            kind?: unknown;
            size?: unknown;
            clicked?: unknown;
            label?: unknown;
            startedAt?: unknown;
            duration?: unknown;
            reason?: unknown;
            origin?: unknown;
            isTopFrame?: unknown;
            socketCount?: unknown;
          };
          if (
            (data.kind === "hook-ready" || data.kind === "socket-observed") &&
            typeof data.origin === "string" &&
            typeof data.isTopFrame === "boolean" &&
            typeof data.socketCount === "number" &&
            Number.isInteger(data.socketCount) &&
            data.socketCount >= 0
          ) {
            session.pageActionContexts.set(key, {
              origin: data.origin,
              isTopFrame: data.isTopFrame,
              socketCount: data.socketCount,
            });
            publishPageActionStatus(session, data.origin, data.isTopFrame);
            return;
          }
          if (data.kind !== "action") return;
          if (data.size !== 59 || typeof data.clicked !== "boolean") return;
          const duration = typeof data.duration === "number" && Number.isFinite(data.duration)
            ? Math.max(0, data.duration)
            : 0;
          const startedAt = typeof data.startedAt === "number" && Number.isFinite(data.startedAt)
            ? data.startedAt
            : Date.now();
          const observation: Extract<WorkerEvent, { type: "rule-observation" }> = {
            type: "rule-observation",
            capturedAt: startedAt,
            frameId: `page-${++frameCounter}`,
            direction: "receive",
            size: 59,
            pageSignal: typeof data.label === "string" ? "possible-active" : "unclear",
            pageEvidence: typeof data.label === "string" ? data.label : null,
            pageStateAgeMs: 0,
            actionLabel: data.clicked && typeof data.label === "string" ? data.label : null,
            actionStartedAt: startedAt,
            actionCompletedAt: data.clicked ? Math.round(startedAt + duration) : null,
            actionDurationMs: duration,
            clickTargetFound: data.clicked,
            decisionLatencyMs: duration,
            outcome: data.clicked ? "triggered" : "action-skipped",
            reason: typeof data.reason === "string" ? data.reason : "Page-side action completed.",
          };
          session.latestRuleObservation = observation;
          broadcast(session, observation);
        } catch { /* Ignore malformed fast-action reports. */ }
        return;
      }
      if (event.name !== "protoInspectorPageView") return;
      try {
        const data=JSON.parse(event.payload) as {title?:unknown;url?:unknown;text?:unknown;controls?:unknown;__protoInspectorDemoSignal?:unknown};
        const controls=Array.isArray(data.controls)?data.controls.slice(0,100) as Array<{index:number;kind:string;label:string;value:string;color:string;disabled:boolean}>:[];
        session.pageSnapshots.set(key, {
          sessionId: targetSessionId,
          executionContextId,
          capturedAt: Date.now(),
          title: typeof data.title === "string" ? data.title : "",
          url: typeof data.url === "string" ? data.url : "",
          text: typeof data.text === "string" ? data.text.slice(0, 20_000) : "",
          controls,
        });
        broadcastPageView(session);
      } catch { /* Ignore malformed page payloads. */ }
      return;
    }
    case "Network.webSocketCreated": {
      const parsed = parseWebSocketCreated(params);
      if (!parsed) return;
      const event = { ...parsed, requestId: scopedRequestId(parsed.requestId) };
      const info: ConnectionInfo = {
        id: event.requestId,
        url: event.url,
        state: "connecting",
        discoveredAt: Date.now(),
        ...(event.initiator?.url ? { initiator: event.initiator.url } : {}),
      };
      const record = session.store.upsertConnection(info);
      broadcast(session, { type: "connection-added", record });
      return;
    }
    case "Network.webSocketWillSendHandshakeRequest": {
      const parsed = parseHandshakeRequest(params);
      if (!parsed) return;
      const event = { ...parsed, requestId: scopedRequestId(parsed.requestId) };
      const record = session.store.updateConnection(event.requestId, { state: "connecting" });
      if (record) broadcast(session, { type: "connection-updated", record });
      return;
    }
    case "Network.webSocketHandshakeResponseReceived": {
      const parsed = parseHandshakeResponse(params);
      if (!parsed) return;
      const event = { ...parsed, requestId: scopedRequestId(parsed.requestId) };
      const headers = event.response?.headers ?? {};
      const protocol = headers["sec-websocket-protocol"];
      const extensions = headers["sec-websocket-extensions"];
      const record = session.store.updateConnection(event.requestId, {
        state: "open",
        ...(event.response?.status !== undefined ? { handshakeStatus: event.response.status } : {}),
        ...(protocol ? { protocol } : {}),
        ...(extensions ? { extensions } : {}),
      });
      if (record) broadcast(session, { type: "connection-updated", record });
      return;
    }
    case "Network.responseReceived": {
      // Chrome may expose the actual peer endpoint on the HTTP Upgrade response.
      // Attach it to the WebSocket request so native TCP flows can be matched
      // by endpoint instead of relying on DNS cache visibility or timing alone.
      if (!params || typeof params !== "object") return;
      const responseEvent = params as {
        requestId?: unknown;
        response?: { remoteIPAddress?: unknown; remotePort?: unknown };
      };
      if (typeof responseEvent.requestId !== "string") return;
      const requestId = scopedRequestId(responseEvent.requestId);
      if (!session.store.getConnection(requestId)) return;
      const remoteAddress = responseEvent.response?.remoteIPAddress;
      const remotePort = responseEvent.response?.remotePort;
      if (typeof remoteAddress !== "string" || remoteAddress.length === 0) return;
      const record = session.store.updateConnection(requestId, {
        remoteAddress,
        ...(typeof remotePort === "number" && Number.isInteger(remotePort) ? { remotePort } : {}),
      });
      if (record) broadcast(session, { type: "connection-updated", record });
      return;
    }
    case "Network.webSocketFrameSent": {
      const event = parseFrameEvent(params);
      if (!event) return;
      captureFrame(session, scopedRequestId(event.requestId), "send", event.timestamp, event.response);
      return;
    }
    case "Network.webSocketFrameReceived": {
      const event = parseFrameEvent(params);
      if (!event) return;
      captureFrame(session, scopedRequestId(event.requestId), "receive", event.timestamp, event.response);
      return;
    }
    case "Network.webSocketFrameError": {
      const parsed = parseFrameErrorEvent(params);
      if (!parsed) return;
      const event = { ...parsed, requestId: scopedRequestId(parsed.requestId) };
      const record = session.store.updateConnection(event.requestId, {
        state: "error",
        errorMessage: event.errorMessage,
      });
      if (record) broadcast(session, { type: "connection-updated", record });
      return;
    }
    case "Network.webSocketClosed": {
      const parsed = parseWebSocketClosed(params);
      if (!parsed) return;
      const event = { ...parsed, requestId: scopedRequestId(parsed.requestId) };
      const record = session.store.updateConnection(event.requestId, {
        state: "closed",
        closedAt: Date.now(),
      });
      if (record) broadcast(session, { type: "connection-updated", record });
      return;
    }
    default:
      return;
  }
}

/** Converts a CDP monotonic seconds value into wall-clock milliseconds. */
function monotonicToWall(session: TabSession, timestamp: number): number {
  const monotonicMs = timestamp * 1000;
  const now = Date.now();
  if (!session.timeAnchor) session.timeAnchor = { monotonicMs, wallMs: now };
  const estimatedWall = session.timeAnchor.wallMs + (monotonicMs - session.timeAnchor.monotonicMs);
  // Re-anchor when the estimate drifts badly, e.g. after the machine sleeps.
  if (Math.abs(now - estimatedWall) > CLOCK_DRIFT_TOLERANCE_MS) {
    session.timeAnchor = { monotonicMs, wallMs: now };
  }
  return Math.round(session.timeAnchor.wallMs + (monotonicMs - session.timeAnchor.monotonicMs));
}

function captureFrame(
  session: TabSession,
  requestId: string,
  direction: "send" | "receive",
  timestamp: number,
  frame: { opcode: number; mask: boolean; payloadData: string },
): void {
  if (session.paused) return;

  let decoded;
  try {
    decoded = decodeCdpFramePayload(frame);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const record = session.store.updateConnection(requestId, {
      state: "error",
      errorMessage: `A ${direction === "send" ? "sent" : "received"} frame could not be converted: ${message}`,
    });
    if (record) broadcast(session, { type: "connection-updated", record });
    return;
  }
  if (decoded.bytes.byteLength > MAX_FRAME_BYTES) return;
  const frameId = `f${++frameCounter}`;

  const recentPageActionReport = session.latestRuleObservation?.actionStartedAt !== null &&
    session.latestRuleObservation?.actionStartedAt !== undefined &&
    Date.now() - session.latestRuleObservation.actionStartedAt <= 100;
  if (
    session.allowAutoActions &&
    direction === "receive" &&
    decoded.bytes.byteLength === 59 &&
    !recentPageActionReport
  ) {
    const pending: Extract<WorkerEvent, { type: "rule-observation" }> = {
      type: "rule-observation",
      capturedAt: Date.now(),
      frameId,
      direction,
      size: 59,
      pageSignal: "page-side result pending",
      pageEvidence: null,
      pageStateAgeMs: null,
      actionLabel: null,
      actionStartedAt: null,
      actionCompletedAt: null,
      actionDurationMs: null,
      clickTargetFound: null,
      decisionLatencyMs: 0,
      outcome: "unknown",
      reason: "CDP detected the 59-byte frame; waiting for the page-side hook result.",
    };
    session.latestRuleObservation = pending;
    broadcast(session, pending);
    setTimeout(() => {
      if (!session.attached || session.latestRuleObservation !== pending) return;
      const missingHookReport: Extract<WorkerEvent, { type: "rule-observation" }> = {
        ...pending,
        capturedAt: Date.now(),
        reason: "CDP saw the frame, but the page-side hook did not report it. Reload after capture starts; if this persists, the socket may be worker-owned.",
      };
      session.latestRuleObservation = missingHookReport;
      broadcast(session, missingHookReport);
    }, 100);
  }

  if (!session.store.getConnection(requestId)) {
    // A frame can arrive for a connection created before the panel connected.
    session.store.upsertConnection({
      id: requestId,
      url: "(URL not observed)",
      state: "open",
      discoveredAt: Date.now(),
    });
  }

  const protobufLike = decoded.bytes.byteLength > 0 && looksLikeProtobuf(decoded.bytes);
  const summary = protobufLike ? summarizeWireFields(decoded.bytes) : undefined;
  const captured: CapturedFrame = {
    id: frameId,
    connectionId: requestId,
    direction,
    kind: decoded.kind,
    timestamp: monotonicToWall(session, timestamp),
    monotonicTime: Math.round(timestamp * 1000),
    bytes: decoded.bytes,
    text: decoded.text,
    opcode: frame.opcode,
    protobufLike,
    ...(summary ? { wireSummary: summary } : {}),
    decodeStatus: decoded.bytes.byteLength === 0 ? "payload-empty" : "not-attempted",
    ...(decoded.note ? { decodeError: decoded.note } : {}),
  };
  const metadata = session.store.addFrame(captured);
  // Ship the bytes with the frame: the panel decodes immediately, so the table
  // can name the message type rather than asking for each payload on demand.
  const payload: FramePayloadResponse = {
    type: "frame-payload",
    id: metadata.id,
    base64: bytesToBase64(decoded.bytes),
    text: decoded.text,
  };
  broadcast(session, { type: "frame-added", frame: metadata, payload });
  const record = session.store.updateConnection(requestId, {});
  if (record) broadcast(session, { type: "connection-updated", record });
}

/* ------------------------------------------------------------------ */
/* Port handling                                                       */
/* ------------------------------------------------------------------ */

chrome.runtime.onConnect.addListener((port) => {
  const tabId = tabIdFromPortName(port.name);
  if (tabId === null) return;
  const session = getSession(tabId);
  session.ports.add(port);

  port.onMessage.addListener((message: unknown) => {
    void handleRequest(session, port, message);
  });
  port.onDisconnect.addListener(() => {
    session.ports.delete(port);
    if (session.ports.size === 0) {
      // The last panel for this tab went away (DevTools closed or the panel
      // was reloaded). Release the debugger and drop captured data rather than
      // leaving capture running invisibly in the background.
      void stopCdp(session).then(() => {
        session.store.reset();
        session.pageHookActive = false;
      });
    }
  });

  void settingsReady.then(() => {
    post(port, {
      type: "snapshot",
      status: statusFor(session),
      connections: session.store.listConnections(),
      frames: session.store.listFrames(),
    } satisfies SnapshotResponse);
    sendLatestPageState(port, session);
  });
});

async function handleRequest(session: TabSession, port: chrome.runtime.Port, message: unknown): Promise<void> {
  if (typeof message !== "object" || message === null) return;
  const request = message as PanelRequest;
  switch (request.type) {
    case "start-capture": {
      if (request.allowAutoActions === false) session.allowAutoActions = false;
      startNativeMonitor(session);
      if (request.mode === "page-hook") {
        session.mode = "page-hook";
        session.pageHookActive = true;
        broadcastStatus(session);
        return;
      }
      session.mode = "cdp";
      await startCdp(session);
      await setPageActionEnabled(session, session.allowAutoActions && !session.paused);
      return;
    }
    case "stop-capture": {
      stopNativeMonitor(session);
      await stopCdp(session);
      return;
    }
    case "pause-capture": {
      session.paused = request.paused;
      await setPageActionEnabled(session, session.allowAutoActions && !session.paused);
      broadcastStatus(session);
      return;
    }
    case "clear-capture": {
      session.store.clearFrames();
      broadcast(session, { type: "frames-cleared" });
      broadcastStatus(session);
      return;
    }
    case "set-retention": {
      session.store.setRetention(request.limit);
      settings = { ...settings, retentionLimit: session.store.retention };
      broadcastStatus(session);
      return;
    }
    case "request-status": {
      post(port, { type: "status", status: statusFor(session) });
      return;
    }
    case "request-snapshot": {
      post(port, {
        type: "snapshot",
        status: statusFor(session),
        connections: session.store.listConnections(),
        frames: session.store.listFrames(),
      } satisfies SnapshotResponse);
      sendLatestPageState(port, session);
      return;
    }
    case "click-page-control": {
      if (!session.attached || !Number.isInteger(request.index) || request.index < 0 || request.index >= 100 || !Number.isInteger(request.executionContextId)) return;
      const key = contextKey(request.sessionId, request.executionContextId);
      const context = session.pageContexts.get(key);
      const page = session.pageSnapshots.get(key);
      if (!context?.isDefault || !page || !page.controls.some((control) => control.index === request.index && !control.disabled)) return;
      await chrome.debugger.sendCommand({ tabId: session.tabId, ...(request.sessionId ? { sessionId: request.sessionId } : {}) }, "Runtime.evaluate", {
        expression: `(() => { const visible=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none'};const a=[...document.querySelectorAll('button,a[href],input:not([type=password]):not([type=hidden]),select,textarea,[role=button],[role=link]')].filter(visible).slice(0,100);const e=a[${request.index}];if(!e||e.disabled)return false;e.click();return true})()`,
        contextId: request.executionContextId,
      });
      return;
    }
    case "request-frame": {
      const stored = session.store.getFrameBytes(request.id);
      if (!stored) return;
      post(port, {
        type: "frame-payload",
        id: request.id,
        base64: bytesToBase64(stored.bytes),
        text: stored.text,
      });
      return;
    }

    default:
      return;
  }
}

/* ------------------------------------------------------------------ */
/* Tab lifecycle                                                       */
/* ------------------------------------------------------------------ */

chrome.tabs.onRemoved.addListener((tabId) => {
  const session = sessions.get(tabId);
  if (!session) return;
  session.attached = false;
  session.store.reset();
  session.error = "The inspected tab was closed. Reopen the panel on a new tab to capture again.";
  session.errorCode = "tab-gone";
  // Tell the panel why it went quiet before the session disappears, otherwise
  // it would keep showing the last "capturing" status indefinitely.
  for (const port of session.ports) {
    post(port, { type: "capture-reset" });
    post(port, { type: "status-changed", status: statusFor(session) });
  }
  session.ports.clear();
  sessions.delete(tabId);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status !== "loading") return;
  const session = sessions.get(tabId);
  if (!session) return;
  // A navigation replaces the document, so every captured connection is stale.
  session.store.reset();
  session.timeAnchor = null;
  session.pageActionContexts.clear();
  publishPageActionStatus(session, null, null);
  broadcast(session, { type: "capture-reset" });
  broadcastStatus(session);
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local" || !changes["protoInspector.settings"]) return;
  void loadSettings().then((loaded) => {
    settings = loaded;
    for (const session of sessions.values()) {
      session.store.setRetention(loaded.retentionLimit);
      broadcastStatus(session);
    }
  });
});
