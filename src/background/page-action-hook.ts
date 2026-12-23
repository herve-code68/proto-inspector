export const PAGE_ACTION_HOOK = `(() => {
  if (window.__protoInspectorFastActionHook) return;
  window.__protoInspectorFastActionHook = true;
  window.__protoInspectorFastActionEnabled = false;
  let latched = false;
  let socketCount = 0;

  const selector = 'button,a[href],input:not([type=password]):not([type=hidden]),select,textarea,[role=button],[role=link]';
  const label = (element) => (element.innerText || element.getAttribute('aria-label') || element.getAttribute('placeholder') || element.name || element.type || 'control').trim().slice(0, 120);
  const visible = (element) => {
    const rect = element.getBoundingClientRect();
    const style = getComputedStyle(element);
    return rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && style.display !== 'none';
  };
  const cashoutControls = () => {
    const matches = [];
    const visit = (root) => {
      for (const element of root.querySelectorAll(selector)) {
        if (!element.disabled && element.getAttribute('aria-disabled') !== 'true' && /cash\\s?out|cashout/i.test(label(element)) && visible(element)) {
          matches.push(element);
          if (matches.length > 1) return;
        }
        if (element.shadowRoot) {
          visit(element.shadowRoot);
          if (matches.length > 1) return;
        }
      }
    };
    visit(document);
    return matches;
  };
  const report = (result) => {
    if (typeof window.protoInspectorFastAction === 'function') {
      window.protoInspectorFastAction(JSON.stringify(result));
    }
  };
  const reportStatus = (kind) => report({
    kind,
    origin: location.origin,
    isTopFrame: window === window.top,
    socketCount,
  });
  const byteLength = (data) => {
    if (typeof data === 'string') return new TextEncoder().encode(data).byteLength;
    if (data instanceof ArrayBuffer) return data.byteLength;
    if (ArrayBuffer.isView(data)) return data.byteLength;
    if (typeof Blob !== 'undefined' && data instanceof Blob) return data.size;
    return null;
  };
  const onMessage = (event) => {
    if (byteLength(event.data) !== 59) return;

    const started = performance.now();
    const startedAt = Date.now();
    const reportAction = (clicked, controlLabel, reason) => report({
      kind: 'action',
      size: 59,
      clicked,
      label: controlLabel,
      startedAt,
      duration: Math.max(0, performance.now() - started),
      reason,
    });
    if (window.__protoInspectorFastActionEnabled !== true) {
      reportAction(false, null, 'Observed a 59-byte message, but page actions are disabled.');
      return;
    }

    if (latched) {
      reportAction(false, null, 'Cash Out was already clicked for this page state.');
      return;
    }

    const controls = cashoutControls();
    if (controls.length !== 1) {
      reportAction(false, null, controls.length === 0
          ? 'Page-side check found no unique visible enabled Cash Out control.'
          : 'Page-side check found multiple visible enabled Cash Out controls.');
      return;
    }

    const controlLabel = label(controls[0]);
    latched = true;
    try {
      controls[0].click();
      reportAction(true, controlLabel, 'Clicked the unique visible Cash Out control from the page-side WebSocket handler.');
    } catch (error) {
      latched = false;
      reportAction(false, controlLabel, \`Page-side click failed: \${error instanceof Error ? error.message : String(error)}\`);
    }
  };

  const NativeWebSocket = window.WebSocket;
  const descriptor = Object.getOwnPropertyDescriptor(window, 'WebSocket');
  const ObservedWebSocket = new Proxy(NativeWebSocket, {
    construct(target, args, newTarget) {
      const socket = Reflect.construct(target, args, newTarget);
      socket.addEventListener('message', onMessage);
      socketCount++;
      reportStatus('socket-observed');
      return socket;
    },
  });
  Object.defineProperty(window, 'WebSocket', { ...descriptor, value: ObservedWebSocket });

  new MutationObserver(() => {
    if (latched && cashoutControls().length === 0) latched = false;
  }).observe(document, { subtree: true, childList: true, characterData: true, attributes: true });

  reportStatus('hook-ready');
})()`;
