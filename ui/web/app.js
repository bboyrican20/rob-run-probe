import { normalizeHex, parsePayload, importCapture, filterPackets, createDraft, applyEdit, byteDiff, queueAction, previewQueue, virtualWindow, MAX_HELD, createLiveBuffer, appendLivePacket, semanticArguments, applySemanticEdit } from './model.mjs';
import { connectLive, semanticSummary, sameAutoeditRule } from './live-client.mjs';
import { fieldInputKind, parseFieldOverride, displayFieldValue, classifyFieldInput, stringifyTypedJSON } from './typed-fields.mjs';

// Capture is read-only. Only the explicit live bridge controls can POST a
// nonce-protected held-request operation; local drafts/Play never use that path.
const $ = id => document.getElementById(id);
const SVG_NS = 'http://www.w3.org/2000/svg';
const STORAGE_KEY = 'packet-studio.preferences.v1';
const HEX_RENDER_LIMIT = 4096;
const numberFormat = new Intl.NumberFormat('en-US');
const count = value => numberFormat.format(value);
const node = (tag, className, text) => {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined && text !== null) element.textContent = String(text);
  return element;
};
const icon = (name, small = false) => {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('class', small ? 'icon small' : 'icon');
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(SVG_NS, 'use');
  use.setAttribute('href', `#i-${name}`);
  svg.append(use);
  return svg;
};
const button = (text, className, handler) => {
  const element = node('button', className, text);
  element.type = 'button';
  element.addEventListener('click', handler);
  return element;
};
function readPreferences() {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
    return {
      theme: ['ink', 'slate'].includes(saved.theme) ? saved.theme : 'ink',
      density: ['comfortable', 'compact'].includes(saved.density) ? saved.density : 'comfortable',
      sidebar: ['auto', 'open', 'closed'].includes(saved.sidebar) ? saved.sidebar : 'auto',
      filters: {
        query: typeof saved.filters?.query === 'string' ? saved.filters.query.slice(0, 200) : '',
        preset: ['all', 'laundering', 'named', 'control'].includes(saved.filters?.preset) ? saved.filters.preset : 'all',
        message: typeof saved.filters?.message === 'string' ? saved.filters.message.slice(0, 150) : 'all',
        direction: ['all', 'in', 'out'].includes(saved.filters?.direction) ? saved.filters.direction : 'all'
      }
    };
  } catch {
    return {theme: 'ink', density: 'comfortable', sidebar: 'auto', filters: {query: '', preset: 'all', message: 'all', direction: 'all'}};
  }
}
const preferences = readPreferences();
const state = {
  bridgeRequestOps: new Map(),
  autoedit: {command: 'laundering_take_dirty', continuous: true, raw: new Map(), fields: new Map(), view: null, schemaKey: null, preview: null, previewKey: null},
  mode: 'live', liveConnected: false, captureState: 'waiting', captureError: null, totalSeen: 0, stream: null, liveBuffer: null, streamState: 'connecting', liveRenderTimer: null, bridge: null, bridgeBusy: false, bridgeEdits: new Map(), bridgeViews: new Map(), bridgeRevealed: new Set(), bridgeRequests: new Map(), sourceToken: 0,
  preferences, filters: {...preferences.filters}, packets: [], filtered: [], byId: new Map(), details: new Map(), requests: new Map(), drafts: new Map(), invalid: new Map(), queue: [], events: [], session: null, health: null, selectedId: null, tab: 'parsed', target: 'payload', commandIndex: 0, heldOnly: false, holdMatching: false, bulkBusy: false, loading: true, error: null, source: 'server', generation: 0, selectionToken: 0, holdToken: 0, toastTimer: null, virtualFrame: null
};

function persistPreferences() {
  // Never persist capture bytes, parsed payloads, drafts, held packets or logs.
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({theme: state.preferences.theme, density: state.preferences.density, sidebar: state.preferences.sidebar, filters: state.filters}));
  } catch { /* A blocked storage policy must not break offline inspection. */ }
}
function applyPreferences() {
  document.documentElement.dataset.theme = state.preferences.theme;
  document.documentElement.dataset.density = state.preferences.density;
  document.documentElement.classList.toggle('sidebar-hidden', state.preferences.sidebar === 'closed');
  document.documentElement.classList.toggle('sidebar-visible', state.preferences.sidebar === 'open');
  $('theme-toggle').setAttribute('aria-label', `Switch to ${state.preferences.theme === 'ink' ? 'slate' : 'ink'} theme`);
  $('theme-toggle').title = `Theme: ${state.preferences.theme}. Click to switch.`;
  $('density-toggle').setAttribute('aria-label', state.preferences.density === 'comfortable' ? 'Use compact rows' : 'Use comfortable rows');
  $('density-toggle').title = `${state.preferences.density === 'compact' ? 'Compact · 33px' : 'Comfortable · 35px'} rows. Click to switch.`;
  $('sidebar-toggle').setAttribute('aria-expanded', String(state.preferences.sidebar === 'open' || (state.preferences.sidebar === 'auto' && window.innerWidth > 1370)));
  persistPreferences();
  requestAnimationFrame(() => { renderRows(); revealSelection(); });
}
function toast(message, error = false) {
  clearTimeout(state.toastTimer);
  const element = $('toast');
  element.textContent = message;
  element.classList.toggle('error', error);
  element.hidden = false;
  state.toastTimer = setTimeout(() => { element.hidden = true; }, error ? 6500 : 4200);
}
function utcClock(value) {
  const match = String(value || '').match(/T(\d{2}:\d{2}:\d{2})(?:\.(\d+))?/);
  return match ? `${match[1]}.${(match[2] || '').padEnd(3, '0').slice(0, 3)}` : '—';
}
function utcDate(value) {
  if (!value) return 'Waiting for capture';
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return 'Unknown date';
  return new Intl.DateTimeFormat('en-GB', {day: '2-digit', month: 'short', year: 'numeric', timeZone: 'UTC'}).format(date);
}
function summaryPacket() { return state.byId.get(state.selectedId); }
function currentDraft() { return state.drafts.get(state.selectedId); }
function currentDetail() { return state.details.get(state.selectedId); }
function heldIds() { return new Set(state.queue.map(draft => draft.packetId)); }
function queuedDirty() {
  return state.queue.some(held => state.invalid.has(held.packetId) || (state.drafts.has(held.packetId) && state.drafts.get(held.packetId).payloadHex !== held.payloadHex));
}
function formattedHex(hex) { return hex.match(/.{1,24}/g)?.map(line => line.match(/../g).join(' ')).join('\n') || ''; }

const RESTART_CONFIG_KEY = 'packet-studio.restart-config.v1';
function restoreRestartConfig() {
  if (state.mode !== 'live' || state.source !== 'server' || !state.session?.id) return;
  try {
    const saved = JSON.parse(sessionStorage.getItem(RESTART_CONFIG_KEY) || 'null');
    if (!saved) return;
    sessionStorage.removeItem(RESTART_CONFIG_KEY);
    if (saved.sessionId !== state.session.id || !['laundering_put','laundering_take_dirty'].includes(saved.command)) return;
    state.autoedit.command = saved.command;
    state.autoedit.continuous = saved.continuous === true;
    if (state.autoedit.view) state.autoedit.view.continuous.checked = state.autoedit.continuous;
    for (const command of ['laundering_put','laundering_take_dirty']) {
      const values = {};
      for (const [field,value] of Object.entries(saved.raw?.[command] || {})) {
        if (['amount','entity_id','slot'].includes(field) && typeof value === 'string' && value.length <= 100) values[field] = value;
      }
      state.autoedit.raw.set(command, values);
    }
    // Only raw field proposals are restored. Never receipts, previews or arming.
    state.autoedit.schemaKey = null;
  } catch { /* Disabled or malformed tab storage must not affect inspection. */ }
}
async function restartPacketStudio() {
  if (state.restartBusy) return;
  const loss = state.queue.length || state.invalid.size || [...state.drafts.values()].some(draft => draft.edited);
  if (!window.confirm(`Restart Packet Studio's unprivileged UI backend and reload this page? Native bridge and capture continue untouched, including any existing Native rule. ${loss ? 'Local drafts and the local held preview queue will be lost. ' : ''}Auto-edit field configuration is kept in this tab when storage is available; this page will not auto-arm.`)) return;
  state.restartBusy = true;
  $('restart-menu').open = false;
  $('restart-bridge-button').disabled = true;
  const control = $('restart-button');
  control.disabled = true;
  control.textContent = 'Restarting Packet Studio…';
  try {
    const status = await getJSON('/api/bridge/status');
    if (!status.csrfToken) throw new Error('Runtime restart token unavailable');
    try {
      sessionStorage.setItem(RESTART_CONFIG_KEY, JSON.stringify({sessionId:state.session?.id,
        command:state.autoedit.command, continuous:state.autoedit.continuous,
        raw:Object.fromEntries(state.autoedit.raw)}));
    } catch { toast('Tab storage unavailable: auto-edit field configuration will also be lost.', true); }
    const response = await fetch('/api/restart', {method:'POST', credentials:'same-origin', cache:'no-store',
      signal:AbortSignal.timeout(10000), headers:{'Content-Type':'application/json', 'X-Packet-Studio-CSRF':status.csrfToken}, body:'{}'});
    const result = await response.json();
    if (!response.ok || result.scope !== 'ui-only' || !result.instanceId) throw new Error(result.error || 'UI restart was not acknowledged');
    state.stream?.close();
    toast('UI restarting. Native bridge and capture continue untouched. Waiting for the replacement backend…');
    for (let attempt = 0; attempt < 80; attempt++) {
      try {
        const health = await getJSON('/api/health');
        if (health.appId === 'rob-packet-studio' && health.mode === 'live' && health.instanceId && health.instanceId !== result.instanceId) {
          window.location.reload();
          return;
        }
      } catch { /* The old UI listener is expected to disconnect briefly. */ }
      await new Promise(resolve => setTimeout(resolve, 500));
    }
    throw new Error('Replacement UI did not become healthy. Native bridge and capture are untouched; check ui/restart.log and reload manually');
  } catch (error) { toast(`UI restart not confirmed: ${error.message}`, true); }
  finally {
    state.restartBusy = false;
    control.disabled = false;
    $('restart-bridge-button').disabled = false;
    control.textContent = 'Restart Packet Studio';
  }
}
async function restartBridge() {
  if (state.restartBusy) return;
  if (!window.confirm('Restart only this project\'s Native bridge using ordinary Windows UAC approval? Pending manual holds are refused. Existing Native rules are stopped, not restored: no auto-arm. Game, capture, UI, and same-tab drafts are kept.')) return;
  state.restartBusy = true;
  $('restart-menu').open = false;
  $('restart-button').disabled = true;
  const control = $('restart-bridge-button');
  control.disabled = true;
  control.textContent = 'Restarting Bridge…';
  try {
    const status = await getJSON('/api/bridge/status');
    if (status.held_count || status.pending?.length) throw new Error('Resolve the current manual hold first; nothing was released or restarted');
    if (!status.csrfToken) throw new Error('Runtime restart token unavailable');
    const response = await fetch('/api/bridge/restart', {method:'POST', credentials:'same-origin', cache:'no-store',
      signal:AbortSignal.timeout(10000), headers:{'Content-Type':'application/json', 'X-Packet-Studio-CSRF':status.csrfToken}, body:'{}'});
    const result = await response.json();
    if (!response.ok || result.scope !== 'bridge-only' || !result.operationId) throw new Error(result.error || 'Bridge restart was not acknowledged');
    toast('Bridge restart requested. Approve or cancel the ordinary Windows UAC prompt. Dispatch does not mean ready.');
    for (let attempt = 0; attempt < 120; attempt++) {
      const fresh = await getJSON('/api/bridge/status');
      const operation = fresh.bridgeRestart;
      if (operation?.operationId === result.operationId) {
        if (operation.state === 'ready' && operation.ready === true) {
          toast(`Bridge ready. Verified broker ${operation.brokerPid}; observing only, no auto-arm.`);
          return;
        }
        if (['denied','failed'].includes(operation.state)) throw new Error(operation.error || operation.reason || `Bridge restart ${operation.state}`);
        if (operation.state === 'pending') {
          toast(`Bridge restart pending: ${operation.reason || 'exact readiness not confirmed'}. No automatic retry.`, true);
          return;
        }
      }
      await new Promise(resolve => setTimeout(resolve, 500));
    }
    toast('Bridge restart is still pending; no automatic retry. Check the restart status before taking another action.', true);
  } catch (error) { toast(`Bridge restart not confirmed: ${error.message}`, true); }
  finally {
    state.restartBusy = false;
    $('restart-button').disabled = false;
    control.disabled = false;
    control.textContent = 'Restart Bridge';
  }
}
$('restart-button').addEventListener('click', restartPacketStudio);
$('restart-bridge-button').addEventListener('click', restartBridge);
$('restart-menu').addEventListener('keydown', event => {
  if (event.key === 'Escape') { $('restart-menu').open = false; $('restart-menu-button').focus(); }
});

async function getJSON(path) {
  if (!/^\/api\/(health|session|history|bridge\/status|(?:history\/)?packet\/[1-9]\d*)(?:\?session=[^&]*)?$/.test(path)) throw new Error('Unknown local read API path.');
  const response = await fetch(path, {method: 'GET', credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(15000), headers: {Accept: 'application/json'}});
  if (!response.ok) throw new Error(`Packet Studio returned HTTP ${response.status}.`);
  return response.json();
}
async function getDetail(id) {
  if (state.details.has(id)) return state.details.get(id);
  if (state.requests.has(id)) return state.requests.get(id);
  if (!['server', 'history'].includes(state.source)) throw new Error('Imported packet details are not available.');
  const generation = state.generation;
  const path = state.source === 'history' && state.health?.mode === 'live' ? `/api/history/packet/${id}` : `/api/packet/${id}${state.mode === 'live' ? `?session=${encodeURIComponent(state.session.id || '')}` : ''}`;
  const promise = getJSON(path).then(packet => {
    if (packet.id !== id || typeof packet.payloadHex !== 'string') throw new Error('Packet detail does not match the requested recorded ID.');
    if (generation === state.generation) state.details.set(id, packet);
    return packet;
  }).finally(() => { if (generation === state.generation) state.requests.delete(id); });
  state.requests.set(id, promise);
  return promise;
}
async function loadRecording(view = 'live') {
  if (typeof view !== 'string') view = $('source-select').value;
  const sourceToken = ++state.sourceToken;
  state.stream?.close();
  state.stream = null;
  // Invalidate the previous source immediately, even if the new fetch fails.
  // An unavailable Live view must not retain history rows, IDs, or drafts.
  installRecording({mode: view === 'history' ? 'design-preview' : 'live', liveConnected: false,
    captureState: 'connecting', totalSeen: 0, bufferLimit: 5000, cursor: {session: null, after: 0},
    session: {id: null, source: 'Waiting for selected source', packetCount: 0, durationSeconds: 0}, packets: []}, view === 'history' ? 'history' : 'server');
  state.loading = true;
  state.error = null;
  renderTableEmpty();
  try {
    const health = await getJSON('/api/health');
    if (health.appId !== 'rob-packet-studio') throw new Error('Not a Packet Studio server.');
    if (view === 'live' && health.mode !== 'live') throw new Error('This server is still recorded-preview only. Restart ui/live_backend.py for live capture, or explicitly choose Recorded history.');
    const data = await getJSON(view === 'history' && health.mode === 'live' ? '/api/history' : '/api/session');
    if (!Array.isArray(data.packets) || data.packets.length !== data.session?.packetCount) throw new Error('Snapshot metadata and buffered packet totals disagree.');
    if (sourceToken !== state.sourceToken) return;
    state.health = health;
    installRecording(data, view === 'history' ? 'history' : 'server');
    if (view === 'live') {
      startLiveStream(data);
      refreshBridge();
    }
  } catch (error) {
    if (sourceToken !== state.sourceToken) return;
    state.loading = false;
    state.error = error.message;
    renderTableEmpty();
    $('recording-context').textContent = 'Live source unavailable';
    $('status-source').textContent = 'No historical packets have been substituted for live traffic';
    $('capture-badge').textContent = view === 'live' ? 'LIVE UNAVAILABLE' : 'HISTORY UNAVAILABLE';
    clearInspector('Choose a source or wait for the parent capture.');
  }
}
function startLiveStream(snapshot) {
  state.streamState = 'connecting';
  state.stream = connectLive(snapshot, {
    onReset: data => {
      installRecording(data, 'server', {keepStream: true});
      toast('Capture snapshot reset. Old-session drafts and held preview copies were cleared.');
    },
    onPacket: packet => {
      if (state.mode !== 'live' || !state.liveBuffer) return;
      state.liveBuffer = appendLivePacket(state.liveBuffer, packet);
      if (!state.liveRenderTimer) state.liveRenderTimer = setTimeout(flushLivePackets, 100);
    },
    onStatus: data => {
      if (state.mode !== 'live' || data.session?.id !== state.session?.id) return;
      const wasLive = captureIsLive();
      state.liveConnected = data.liveConnected === true;
      state.captureState = data.captureState;
      state.captureError = data.error || null;
      state.session = {...state.session, ...data.session};
      state.totalSeen = data.totalSeen;
      if (state.liveBuffer) state.liveBuffer.totalSeen = Math.max(state.liveBuffer.totalSeen, data.totalSeen);
      renderSession();
      if (wasLive !== captureIsLive()) renderRows();
      renderQueue();
    },
    onBridge: installBridgeStatus,
    onConnection: status => {
      const wasLive = captureIsLive();
      state.streamState = status;
      if (status !== 'connected') state.liveConnected = false;
      if (state.session) renderSession();
      if (wasLive !== captureIsLive()) renderRows();
    },
    onError: error => { state.streamState = 'stream error'; toast(`Live stream: ${error.message}`, true); }
  });
}
function flushLivePackets() {
  state.liveRenderTimer = null;
  if (state.mode !== 'live' || !state.liveBuffer) return;
  const oldById = state.byId;
  state.packets = state.liveBuffer.packets;
  state.totalSeen = state.liveBuffer.totalSeen;
  state.byId = new Map(state.packets.map(packet => [packet.id, packet]));
  // Held local copies stay reachable, but raw/detail/draft caches remain bounded.
  for (const draft of state.queue) if (oldById.has(draft.packetId)) state.byId.set(draft.packetId, oldById.get(draft.packetId));
  for (const map of [state.details, state.drafts, state.invalid]) for (const id of map.keys()) if (!state.byId.has(id)) map.delete(id);
  if (state.selectedId && !state.byId.has(state.selectedId)) {
    state.selectionToken++;
    state.selectedId = null;
    clearInspector('Selected packet aged out of the bounded live buffer. Hold a local copy to keep it.');
  }
  const counts = new Map(['laundering_put', 'laundering_take_dirty', 'laundering_take'].map(name => [name, 0]));
  for (const packet of state.packets) for (const label of new Set(packet.labels)) counts.set(label, (counts.get(label) || 0) + 1);
  state.messages = [...counts].map(([name, total]) => ({name, count: total})).sort((a, b) => Number(b.name.startsWith('laundering_')) - Number(a.name.startsWith('laundering_')) || b.count - a.count || a.name.localeCompare(b.name));
  renderSidebar();
  renderSession();
  refreshFilters(false, {preserveScroll: true});
  renderQueue();
  if (state.selectedId === null && state.filtered.length) selectPacket(state.filtered.at(-1).id);
}
async function refreshBridge() {
  if (state.health?.mode !== 'live') return;
  try { installBridgeStatus(await getJSON('/api/bridge/status')); }
  catch (error) {
    state.bridge = {ready: false, canForward: false, canEdit: false, mode: 'unavailable', reason: error.message, pending: []};
    renderBridge();
  }
}
function installBridgeStatus(status) {
  const codecChanged = state.bridge && state.bridge.semanticCodecRevision !== status.semanticCodecRevision;
  if (state.bridge?.session_id !== status.session_id) {
    state.bridgeEdits.clear(); state.bridgeRevealed.clear();
    for (const view of state.bridgeViews.values()) view.row.remove();
    state.bridgeViews.clear();
  }
  state.bridge = status;
  if (codecChanged && state.source === 'server' && state.selectedId && state.session?.id === status.session_id) {
    state.details.delete(state.selectedId);
    selectPacket(state.selectedId);
  }
  const tokens = new Set((status.pending || []).map(held => held.token));
  for (const token of state.bridgeEdits.keys()) if (!tokens.has(token)) state.bridgeEdits.delete(token);
  for (const receipt of status.receipts || []) if (state.bridgeRequests.has(receipt.id)) {
    if (state.bridgeRequestOps.get(receipt.id) !== receipt.op || (receipt.session_id && receipt.session_id !== state.session?.id)) continue;
    const previous = state.bridgeRequests.get(receipt.id);
    if (previous === 'queued') {
      if (receipt.op === 'autoedit' && receipt.ok === true && state.autoedit.awaitingReceipt === receipt.id) {
        if (state.autoedit.acceptedReceipt !== receipt.id) {
          state.autoedit.acceptedReceipt = receipt.id;
          const text='autoedit: operation accepted · awaiting matching active-rule readback; not yet confirmed active';
          $('bridge-receipt').textContent=text;toast(text);
        }
        continue;
      }
      state.bridgeRequests.set(receipt.id, receipt.ok === true ? 'confirmed' : 'failed');
      const ruleAction = state.autoedit.awaitingReceipt === receipt.id && state.autoedit.pendingKind === 'apply' ? 'update' : 'arming';
      const text = `${receipt.op}: ${receipt.ok === true ? receipt.op === 'autoedit' ? `${ruleAction} confirmed · not a forwarding receipt or game effect` : 'bridge confirmed request' : `rejected · ${receipt.error || 'unknown reason'}`}`;
      $('bridge-receipt').textContent = text;
      toast(text, !receipt.ok);
    }
  }
  confirmAutoeditReadback(status);
  renderBridge();
}
function confirmAutoeditReadback(status) {
  const config=state.autoedit,id=config.awaitingReceipt;
  if (!id || config.acceptedReceipt!==id || !config.pendingRule || state.bridgeRequests.get(id)!=='queued'
      || state.mode!=='live' || state.source!=='server' || config.pendingSession!==state.session?.id
      || status.session_id!==config.pendingSession) return;
  const active=status.ready===true && status.mode==='armed' && status.autoedit_rule?.rule_id===id && sameAutoeditRule(config.pendingRule,status.autoedit_rule);
  const consumed=config.pendingRule.continuous===false && (status.events||[]).some(event=>{
    if (event.type!=='auto-edit-forwarded' || event.session_id!==config.pendingSession || event.rule_id!==id || event.command!==config.pendingRule.command || event.continuous!==false || event.send_confirmed!==true || event.edited_decoded?.command!==config.pendingRule.command) return false;
    const fields=autoeditSampleArguments(event.edited_decoded);
    const edits=Object.fromEntries(Object.keys(config.pendingRule.edits).map(name=>[name,fields[name]?.value]));
    return sameAutoeditRule(config.pendingRule,{command:event.command,continuous:false,edits,field_types:event.field_types||{}});
  });
  if (!active && !consumed) return;
  state.bridgeRequests.set(id,'confirmed');config.acceptedReceipt=null;
  const text=active ? `autoedit: ${config.pendingKind==='apply'?'update':'arming'} confirmed · active-rule readback matches · not a forwarding receipt or game effect`
    : 'autoedit: acknowledged single-shot already forwarded · rule consumed, not currently active · game effect unverified';
  $('bridge-receipt').textContent=text;toast(text);
}
async function bridgeCommand(command, {applyAutoedit = false} = {}) {
  const bridge = state.bridge;
  if (state.mode !== 'live' || state.source !== 'server' || bridge?.session_id !== state.session?.id || !bridge?.ready || !bridge.csrfToken) { toast(bridge?.reason || 'Current live bridge is not ready.', true); return; }
  if (state.bridgeBusy) return;
  if (command.op === 'autoedit') {
    let expected;
    try { expected = autoeditRule(); } catch (error) { toast(error.message, true); return; }
    const control = applyAutoedit ? state.autoedit.view.apply : state.autoedit.view.arm;
    if (bridge.canAutoEdit !== true || !control || control.disabled || JSON.stringify(expected) !== JSON.stringify(command)) { toast('Valid parser-derived fields and an up-to-date local codec preview are required.', true); return; }
    const experiment = command.edits.amount < 0 ? ` EXPERIMENTAL signed32 override: ${command.edits.amount}, word 0x${(command.edits.amount >>> 0).toString(16).padStart(8,'0')}. Server interpretation is not verified.` : '';
    if (!window.confirm(`${applyAutoedit ? 'Apply and arm updated' : 'Arm'} ${command.continuous ? 'continuous' : 'next-match-once'} automatic editing of ${command.command}: ${JSON.stringify(command.edits)}?${experiment} New matching arrivals use this configuration after bridge acknowledgement. Actual arrivals are edited and immediately forwarded without a human hold. No recorded example is replayed. Already-sent cached retries retain their original edit.`)) return;
  }
  if (command.op === 'release') {
    const held = currentHeld(command.token);
    const data = state.bridgeEdits.get(command.token);
    if (!held || bridge.canForward !== true || data?.invalid.size || data?.release.disabled || (held.deadline_warning === true && command.acknowledge_deadline_risk !== true)) {
      toast('Current held token, valid edits and any visible deadline-risk acknowledgement are required.', true); return;
    }
  }
  if (command.op === 'arm' && !window.confirm(`Hold future genuine ${command.commands.join(', ')} requests? This changes live traffic handling until Disarm. It does not replay old packets.`)) return;
  if (command.op === 'release' && !window.confirm('Forward this current genuinely held request through the privileged bridge? This is a live action, not Play preview.')) return;
  if (command.op === 'disarm' && bridge.pending?.length && !window.confirm('Disarm stops future matching. Current manual holds remain held until explicit Forward held or actual session loss. Continue?')) return;
  state.bridgeBusy = true;
  renderBridge();
  try {
    const response = await fetch('/api/bridge/command', {method: 'POST', credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(10000),
      headers: {'Content-Type': 'application/json', 'X-Packet-Studio-CSRF': bridge.csrfToken}, body: stringifyTypedJSON(command)});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || `Bridge returned HTTP ${response.status}.`);
    state.bridgeRequests.set(result.id, 'queued');
    state.bridgeRequestOps.set(result.id, command.op);
    if (command.op === 'autoedit') {
      state.autoedit.awaitingReceipt=result.id;state.autoedit.pendingKind=applyAutoedit?'apply':'arm';
      state.autoedit.pendingRule=JSON.parse(stringifyTypedJSON(command));state.autoedit.pendingSession=bridge.session_id;state.autoedit.acceptedReceipt=null;
    }
    if (command.op === 'release') {
      const data = state.bridgeEdits.get(command.token);
      if (data) data.awaitingReceipt = result.id;
    }
    $('bridge-receipt').textContent = `${command.op} queued · awaiting privileged receipt (${result.id.slice(0, 8)}). Not confirmed or claimed sent.`;
    toast(command.op === 'autoedit' ? 'Rule queued. Awaiting arming receipt; forwarding requires a separate actual-arrival event.' : 'Bridge request queued. Awaiting an execution receipt; no success is assumed.');
    await refreshBridge();
  } catch (error) { toast(`Bridge command not confirmed: ${error.message}. Check receipts before retrying.`, true); }
  finally { state.bridgeBusy = false; renderBridge(); }
}
function heldSemantic(held) {
  const semantic = held.decoded || held.semantic || held;
  return {...semantic, command: semantic.command || held.command, arguments: semantic.arguments || held.arguments || []};
}
function currentHeld(token) {
  if (state.mode !== 'live' || state.source !== 'server' || state.bridge?.session_id !== state.session?.id) return null;
  return (state.bridge.pending || []).find(held => held.token === token) || null;
}
function matchingHeldPacket(held) {
  if (!currentHeld(held.token)) return null;
  const current = packet => packet.captureSessionId === state.session?.id && packet.direction === 'out';
  const hash = held.original_payload_sha256;
  const hashMatch = typeof hash === 'string' && /^[a-f0-9]{64}$/.test(hash) && state.packets.find(packet => current(packet) && packet.payloadSha256 === hash);
  if (hashMatch) return hashMatch;
  const body = held.body_hex || held.original_body_hex;
  if (typeof body !== 'string' || !/^(?:[a-fA-F0-9]{2})+$/.test(body)) return null;
  return [...state.details.values()].find(packet => current(packet) && state.byId.has(packet.id) && packet.parsed?.commands?.some(command => command.application?.data_hex?.toLowerCase() === body.toLowerCase())) || null;
}
function updateHeldControls(data) {
  const held = currentHeld(data.token);
  const bridge = state.bridge;
  const ready = Boolean(held && bridge.ready === true);
  for (const input of data.inputs.values()) input.disabled = !ready || bridge.canEdit !== true || state.bridgeBusy;
  const awaiting = data.awaitingReceipt && state.bridgeRequests.get(data.awaitingReceipt) !== 'failed';
  data.release.disabled = !ready || bridge.canForward !== true || state.bridgeBusy || data.invalid.size > 0 || awaiting || (bridge.queuedTokens || []).includes(data.token) || (held?.deadline_warning === true && data.acknowledged !== true);
  if (data.acknowledgement) data.acknowledgement.disabled = !ready || state.bridgeBusy;
  data.release.title = data.release.disabled ? bridge?.reason || 'Wait for bridge capability, valid fields or receipt.' : 'Forward only this current genuinely held request with these proven typed edits.';
}
function renderBridge() {
  renderAutoedit();
  const bridge = state.bridge;
  const live = state.mode === 'live' && state.source === 'server';
  const currentSession = live && bridge?.session_id === state.session?.id;
  const ready = currentSession && bridge?.ready === true;
  $('bridge-mode').textContent = live ? bridge?.mode || 'unavailable' : 'history · disabled';
  $('bridge-reason').textContent = !live ? 'History and local drafts cannot be sent. Return to Live for genuinely held requests.' : bridge?.reason || (ready ? `${bridge.held_count || 0} genuinely held · allowlisted operations only` : 'Privileged bridge unavailable. Nothing is armed by this page.');
  $('bridge-arm').disabled = !ready || state.bridgeBusy;
  $('bridge-disarm').disabled = !ready || state.bridgeBusy;
  $('bridge-command').disabled = !ready || state.bridgeBusy;
  const pending = currentSession ? (bridge.pending || []).filter(held => typeof held.token === 'string' && held.token) : [];
  const container = $('bridge-held');
  const tokens = new Set(pending.map(held => held.token));
  for (const [token, view] of state.bridgeViews) if (!tokens.has(token)) { view.row.remove(); state.bridgeViews.delete(token); }
  if (!pending.length) {
    container.replaceChildren(node('p', 'application-note', live ? 'No manual held request. Automatic on-arrival edits do not wait here for human approval. Old packets are never injection templates.' : 'Recorded/history packets remain local-only drafts.'));
    return;
  }
  if (!state.bridgeViews.size) container.replaceChildren();
  for (const held of pending) {
    const semantic = heldSemantic(held);
    let data = state.bridgeEdits.get(held.token);
    if (!data) { data = {token: held.token, values: {}, raw: {}, invalid: new Set(), inputs: new Map(), acknowledged: false}; state.bridgeEdits.set(held.token, data); }
    let view = state.bridgeViews.get(held.token);
    if (!view) {
      const row = node('section', 'bridge-pending');
      row.dataset.token = held.token;
      row.setAttribute('aria-label', 'Actual held request');
      const heading = node('div', 'bridge-pending-title');
      const fields = node('div', 'semantic-fields');
      const amountNote = node('span', 'application-note');
      const packetLink = button('', 'text-button bridge-packet-link', () => {
        const match = matchingHeldPacket(currentHeld(held.token) || held);
        if (match) return selectPacket(match.id, {reveal: true, inspect: true});
      });
      const holdNote = node('p', 'bridge-hold-note');
      const warning = node('p', 'bridge-deadline-warning');
      const acknowledgement = node('input', 'bridge-deadline-ack');
      acknowledgement.type = 'checkbox'; acknowledgement.checked = false;
      acknowledgement.dataset.token = held.token;
      acknowledgement.setAttribute('aria-label', 'Acknowledge application deadline risk for this held request');
      const riskLabel = node('label', 'bridge-risk-ack');
      riskLabel.append(acknowledgement, node('span', '', 'I understand the application deadline is unknown and continues while held; forwarding may be rejected or the session may have changed.'));
      data.acknowledgement = acknowledgement;
      acknowledgement.addEventListener('change', () => { data.acknowledged = acknowledgement.checked === true; updateHeldControls(data); });
      const release = button('Forward held', 'button primary bridge-release', () => {
        if (!currentHeld(held.token) || release.disabled) return;
        return bridgeCommand({op: 'release', token: held.token, edits: {...data.values}, acknowledge_deadline_risk: data.acknowledged === true});
      });
      row.append(heading, packetLink, fields, amountNote, holdNote, warning, riskLabel, release);
      view = {row, heading, packetLink, fields, amountNote, holdNote, warning, riskLabel, release};
      state.bridgeViews.set(held.token, view);
      container.append(row);
    }
    data.release = view.release;
    view.heading.textContent = `ACTUAL HELD REQUEST · ${held.command || semantic.command || 'Held command'} · ${held.token.slice(0, 12)}`;
    view.heading.title = `Genuine held token: ${held.token}\nOriginal SHA-256: ${held.original_payload_sha256 || 'not supplied'}`;
    const match = matchingHeldPacket(held);
    view.packetLink.hidden = !match;
    view.packetLink.textContent = match ? `Inspect matching current packet #${match.id} · local-only` : '';
    const args = semanticArguments(semantic);
    const schemaKey = JSON.stringify(args);
    if (view.schemaKey !== schemaKey) {
      view.schemaKey = schemaKey;
      data.inputs.clear(); data.invalid.clear(); data.values = {};
      const fields = document.createDocumentFragment();
      for (const arg of args) {
        const label = node('label', 'semantic-field');
        label.append(node('span', '', `${arg.name} · ${arg.type || 'unknown type'}`));
        if (arg.editable) {
          const input = node('input', 'bridge-argument');
          input.type = 'text'; input.inputMode = 'numeric'; input.value = data.raw[arg.name] ?? displayFieldValue(arg.value);
          input.dataset.token = held.token; input.dataset.field = arg.name;
          input.setAttribute('aria-label', `${held.command} ${arg.name}`);
          const validate = () => {
            data.raw[arg.name] = input.value;
            try {
              const edited = applySemanticEdit({semanticEdits: {}}, heldSemantic(currentHeld(held.token) || held), arg.name, input.value);
              if (edited.semanticEdits[arg.name] !== arg.value) data.values[arg.name] = edited.semanticEdits[arg.name];
              else delete data.values[arg.name];
              data.invalid.delete(arg.name); input.setAttribute('aria-invalid', 'false'); input.title = '';
            } catch (error) { data.invalid.add(arg.name); input.setAttribute('aria-invalid', 'true'); input.title = error.message; }
            updateHeldControls(data);
          };
          data.inputs.set(arg.name, input);
          input.addEventListener('input', validate);
          validate();
          label.append(input);
        } else label.append(node('code', '', arg.value === null || arg.value === undefined ? 'Not decoded' : displayFieldValue(arg.value)));
        if (arg.reason || arg.source) label.append(node('small', '', arg.reason || arg.source));
        fields.append(label);
      }
      view.fields.replaceChildren(fields);
    }
    const amount = semantic.amount;
    view.amountNote.textContent = amount?.value !== null && amount?.value !== undefined ? `Original amount: ${amount.value} · ${amount.source || 'codec evidence'}` : amount?.reason || 'Amount not proven; no money value inferred.';
    const heldSeconds = Number.isFinite(held.held_for_seconds) ? `${held.held_for_seconds.toFixed(1)}s` : 'duration unknown';
    view.holdNote.textContent = held.hold_policy === 'manual' ? `Manual hold · held ${heldSeconds}. Held until explicit Forward held or actual session loss. No automatic forwarding on warning or Disarm.` : `Held ${heldSeconds} · hold policy: ${held.hold_policy || 'not supplied'}.`;
    view.warning.hidden = held.deadline_warning !== true;
    view.riskLabel.hidden = held.deadline_warning !== true;
    view.warning.textContent = 'Software warning (local 3s threshold, not a known client timeout): application deadline is unknown and continues while held. This warning does not release the request.';
    updateHeldControls(data);
    if (!state.bridgeRevealed.has(held.token)) {
      state.bridgeRevealed.add(held.token);
      $('live-bridge').open = true;
      view.row.scrollIntoView({block: 'nearest', behavior: 'auto'});
      const first = data.inputs.get('amount') || data.inputs.values().next().value;
      (first && !first.disabled ? first : view.release).focus({preventScroll: true});
    }
  }
}

function autoeditRule() {
  const config = state.autoedit;
  const schema = state.bridge?.autoeditSchema?.[config.command];
  if (!schema || !Object.values(schema).some(field => field.editable === true)) throw new Error('No verified editable schema for this command.');
  const edits = {}, fieldTypes = {};
  const raw = config.raw.get(config.command) || {};
  for (const [name, field] of Object.entries(schema)) {
    const text = raw[name] ?? '';
    if (text.trim() === '') continue;
    try {
      const result = classifyFieldInput(text,field);
      if (!result.preserve) {
        edits[name] = result.value;
        const legacySignedAmount = name === 'amount' && config.command === 'laundering_take_dirty' && result.wireType === 'int32' && result.value < 0 && field.experimental_encoding === 'signed32-twos-complement';
        if (!result.intended && !legacySignedAmount) fieldTypes[name] = result.wireType;
      }
    }
    catch (error) { throw new Error(`${name}: ${error.message}`); }
  }
  if (Object.keys(fieldTypes).length && config.command === 'laundering_take_dirty' && typeof edits.amount === 'number' && edits.amount < 0 && !fieldTypes.amount && schema.amount?.experimental_encoding === 'signed32-twos-complement') fieldTypes.amount='int32';
  return {op: 'autoedit', command: config.command, edits, continuous: config.continuous === true, ...(Object.keys(fieldTypes).length ? {field_types:fieldTypes} : {})};
}
function autoeditPreviewCommand(rule = autoeditRule()) {
  return {command:rule.command,edits:rule.edits,...(rule.field_types ? {field_types:rule.field_types} : {})};
}
function autoeditSampleArguments(decoded) {
  const argumentsValue = decoded?.arguments || {};
  return Array.isArray(argumentsValue) ? Object.fromEntries(argumentsValue.map(field => [field.name, field])) : argumentsValue;
}
function renderAutoeditComparison(container, comparison, title) {
  const before = autoeditSampleArguments(comparison.original_decoded);
  const after = autoeditSampleArguments(comparison.edited_decoded);
  const source = comparison.source || {};
  const origin = `${source.mode || 'actual-on-arrival'} · ${source.capture || source.session_id || state.session?.id || 'source not supplied'}${source.packet_id !== undefined || source.id !== undefined ? ` · packet #${source.packet_id ?? source.id}` : ''}`;
  const fields = node('div', 'semantic-fields');
  for (const name of new Set([...Object.keys(before), ...Object.keys(after)])) {
    const field = node('div', 'semantic-field');
    const value = item => displayFieldValue(item?.value);
    field.append(node('span', '', `${name} · ${before[name]?.type || after[name]?.type || 'type unresolved'}`), node('code', '', `${value(before[name])} → ${value(after[name])}`));
    if (before[name]?.value !== after[name]?.value) field.classList.add('autoedit-changed');
    fields.append(field);
  }
  const raw = node('details', 'autoedit-raw');
  raw.append(node('summary', '', 'Raw body / payload diff (diagnostics)'));
  for (const boundary of ['body', 'payload']) {
    const original = comparison[`original_${boundary}_hex`], edited = comparison[`edited_${boundary}_hex`];
    if (typeof original !== 'string' || typeof edited !== 'string') continue;
    raw.append(node('pre', 'semantic-evidence', `${boundary} original: ${original}\n${boundary} edited:   ${edited}`));
    if (/^(?:[a-f\d]{2})*$/i.test(original) && /^(?:[a-f\d]{2})*$/i.test(edited)) {
      const changed = byteDiff(original, edited).filter(byte => byte.changed);
      raw.append(node('pre', 'semantic-evidence', `${changed.length} changed ${boundary} bytes\n${changed.slice(0, 256).map(byte => `@${byte.offset}: ${byte.before ?? 'absent'} → ${byte.after ?? 'absent'}`).join('\n')}`));
    }
  }
  container.replaceChildren(node('h4', '', title), node('p', 'application-note', origin), fields,
    node('p', 'application-note', comparison.mode === 'configuration-example-preview' ? 'Local encoded example only; not a held request or send template. Native uses each new actual arrival.' : 'Native send admission only; application execution/game effect is not verified.'), raw);
  if (comparison.encoding_mode === 'experimental-signed32') {
    const native = autoeditSampleArguments(comparison.native_decoded);
    container.append(node('p','application-note autoedit-experimental',`EXPERIMENTAL signed32 override · signed amount ${after.amount?.value}; canonical 31-bit parser reads ${native.amount?.value ?? 'unknown'}. The sign bit uses reserved lane space; actual server interpretation is unknown.`));
  }
  if (comparison.mode !== 'configuration-example-preview') container.append(node('p', 'application-note', `Actual token: ${comparison.token || 'not supplied'} · rule: ${comparison.rule_id || 'not supplied'} · ${comparison.continuous === true ? 'continuous' : 'next match once'} · Native latency: ${Number.isFinite(comparison.latency_ms) ? `${comparison.latency_ms} ms` : 'not supplied'}. Preview is after immediate send admission, not a human approval hold.`));
}
function scheduleAutoeditPreview() {
  const config = state.autoedit;
  let rule;
  try { rule = autoeditRule(); } catch { return; }
  if (state.mode !== 'live' || state.source !== 'server' || !state.bridge?.csrfToken || state.bridge.session_id !== state.session?.id) return;
  const key = stringifyTypedJSON([state.session?.id, config.schemaKey, state.bridge.semanticCodecRevision, autoeditPreviewCommand(rule)]);
  if (key === config.scheduledKey) return;
  config.scheduledKey = key;
  clearTimeout(config.previewTimer);
  config.previewTimer = setTimeout(() => refreshAutoeditPreview(), 250);
}
async function refreshAutoeditPreview() {
  const config = state.autoedit;
  clearTimeout(config.previewTimer);
  let rule;
  try { rule = autoeditRule(); } catch (error) { config.previewError = error.message; renderAutoedit(); return; }
  const bridge = state.bridge, generation = state.generation;
  if (state.mode !== 'live' || state.source !== 'server' || bridge?.session_id !== state.session?.id || !bridge.csrfToken) return;
  const command = autoeditPreviewCommand(rule);
  const key = stringifyTypedJSON(command), serial = (config.previewSerial || 0) + 1;
  config.previewSerial = serial; config.previewKey = null; config.previewError = null;
  renderAutoedit();
  try {
    const response = await fetch('/api/bridge/autoedit/preview', {method:'POST', credentials:'same-origin', cache:'no-store', signal:AbortSignal.timeout(10000),
      headers:{'Content-Type':'application/json','X-Packet-Studio-CSRF':bridge.csrfToken}, body:stringifyTypedJSON(command)});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || `Preview returned HTTP ${response.status}.`);
    if (generation !== state.generation || serial !== config.previewSerial || key !== stringifyTypedJSON(autoeditPreviewCommand())) return;
    if (result.command !== rule.command || result.original_decoded?.command !== rule.command || result.edited_decoded?.command !== rule.command || !['recorded-example','current-observed'].includes(result.source?.mode)) throw new Error('Preview provenance or parsed command disagrees with selection.');
    config.preview = result; config.previewKey = key;
    renderAutoeditComparison($('autoedit-config-preview'),result,'CONFIGURATION EXAMPLE · LOCAL CODEC PREVIEW');
  } catch (error) {
    if (generation !== state.generation || serial !== config.previewSerial) return;
    config.previewError = error.message; config.preview = null; config.previewKey = null;
    $('autoedit-config-preview').replaceChildren(node('p','application-note',`Local codec preview unavailable: ${error.message}. No send or IPC append occurred.`));
  }
  renderAutoedit();
}
function renderAutoedit() {
  const config = state.autoedit;
  const live = state.mode === 'live' && state.source === 'server';
  const current = live && state.bridge?.session_id === state.session?.id;
  if (!config.view) {
    const toolbar = node('div', 'bridge-toolbar');
    const commandLabel = node('label', '', 'Parse command ');
    const command = node('select', 'autoedit-command');
    command.setAttribute('aria-label', 'Automatic edit parsed command');
    const fields = node('div', 'semantic-fields autoedit-fields');
    const continuous = node('input', 'autoedit-continuous');
    continuous.type = 'checkbox'; continuous.checked = config.continuous === true;
    const continuousLabel = node('label', 'autoedit-continuous-label');
    continuousLabel.append(continuous, node('span', '', 'Continuous (off = next match once)'));
    const arm = button('Arm auto-edit + forward', 'button primary autoedit-arm', () => {
      if (!arm.disabled) return bridgeCommand(autoeditRule());
    });
    const apply = button('Apply changes', 'button primary autoedit-apply', () => {
      if (!apply.disabled) return bridgeCommand(autoeditRule(), {applyAutoedit:true});
    });
    commandLabel.append(command); toolbar.append(commandLabel, continuousLabel, arm, apply);
    $('autoedit-form').replaceChildren(toolbar, fields);
    config.view = {command, fields, continuous, arm, apply};
    command.addEventListener('change', () => { config.command = command.value; config.preview = null; config.previewKey = null; renderAutoedit(); });
    continuous.addEventListener('change', () => { config.continuous = continuous.checked === true; renderAutoedit(); });
  }
  const view = config.view;
  const names = [...new Set([config.command, ...Object.keys(state.bridge?.autoeditSchema || {}), ...Object.keys(state.bridge?.autoeditExamples || {}), ...(state.messages || []).map(message => message.name)])];
  const namesKey = JSON.stringify(names);
  if (view.namesKey !== namesKey) {
    view.command.replaceChildren(...names.map(name => { const option = node('option', '', name); option.value = name; return option; }));
    view.namesKey = namesKey;
  }
  view.command.value = config.command;
  view.command.disabled = !live || state.bridgeBusy;
  view.continuous.disabled = !live || state.bridgeBusy;
  const schema = current ? state.bridge?.autoeditSchema?.[config.command] : null;
  const schemaKey = JSON.stringify([config.command, schema]);
  if (schemaKey !== config.schemaKey) {
    config.schemaKey = schemaKey;
    config.fields.clear();
    const raw = config.raw.get(config.command) || {};
    config.raw.set(config.command, raw);
    const fields = document.createDocumentFragment();
    for (const [name, field] of Object.entries(schema || {})) {
      const label = node('label', 'semantic-field autoedit-field');
      const nativeRange = field.minimum_decimal || field.maximum_decimal ? `${field.minimum_decimal ?? field.minimum}…${field.maximum_decimal ?? field.maximum}` : Number.isSafeInteger(field.minimum) && Number.isSafeInteger(field.maximum) ? `${field.minimum}…${field.maximum}` : 'range unresolved';
      label.append(node('span', '', `${name} · ${field.type || 'type unresolved'} · ${nativeRange}`));
      if (field.experimental_encoding === 'signed32-twos-complement') label.append(node('small','autoedit-experimental',`Negative override allowed: ${field.experimental_minimum}…-1 · experimental signed32 two's complement, outside the canonical schema.`));
      const kind = fieldInputKind(field);
      let input = null;
      const intent = node('small','autoedit-intent','Preserve actual arrival');
      if (field.editable === true && kind) {
        label.append(node('small', 'autoedit-field-status', 'Editable · blank preserves the actual arrival'));
        input = node('input', 'autoedit-argument');
        input.type='text'; input.inputMode='text';
        input.value = raw[name] ?? '';
        input.placeholder = kind === 'string' ? 'Text; JSON "" overrides with empty text' : ['list','map','composite'].includes(kind) ? 'JSON value; blank preserves arrival' : kind === 'bytes' ? 'Hexadecimal bytes' : 'Preserve actual arrival'; input.dataset.field = name;
        input.setAttribute('aria-label', `Auto-edit ${config.command} ${name}`);
        input.addEventListener('input', () => { raw[name] = input.value; config.preview = null; config.previewKey = null; renderAutoedit(); });
        label.append(input,intent);
      } else label.append(node('small', 'autoedit-field-status', `Read-only · unresolved schema/catalog · ${field.reason || 'No verified editable serializer'}`));
      const sample = node('code', 'autoedit-sample'); label.append(sample);
      config.fields.set(name, {input, sample, label, intent}); fields.append(label);
    }
    if (!schema || !Object.values(schema).some(field => field.editable === true)) fields.append(node('p', 'application-note', 'No verified editable schema for this selected command. Automatic editing is disabled.'));
    view.fields.replaceChildren(fields);
  }
  const example = state.bridge?.autoeditExamples?.[config.command];
  const samples = autoeditSampleArguments(config.preview?.original_decoded || example?.decoded);
  for (const [name, field] of config.fields) {
    const value = samples[name]?.value;
    field.sample.textContent = `Parsed sample: ${displayFieldValue(value)}`;
    if (field.input) {
      field.input.disabled = !live || state.bridgeBusy;
      try {
        const result = classifyFieldInput(field.input.value,schema[name]);
        const intent = result.preserve ? 'preserve' : result.intended ? 'intended' : 'experimental';
        field.input.dataset.intent = field.label.dataset.intent = intent;
        field.intent.textContent = result.preserve ? 'Preserve actual arrival' : result.intended ? `Intended · expected ${schema[name].type || schema[name].kind}` : `Unintended · auto-serialized as ${result.wireType} · Apply is allowed`;
      } catch (error) { field.input.dataset.intent = field.label.dataset.intent = 'unserializable'; field.intent.textContent = error.message; }
    }
  }
  let rule, error;
  try { rule = autoeditRule(); } catch (caught) { error = caught.message; }
  const hasEdits = rule && Object.keys(rule.edits).length > 0;
  const validPreview = rule && config.previewKey === stringifyTypedJSON(autoeditPreviewCommand(rule));
  const awaiting = config.pendingSession===state.session?.id && config.awaitingReceipt && state.bridgeRequests.get(config.awaitingReceipt) === 'queued';
  const active = current && state.bridge?.mode === 'armed' ? state.bridge.autoedit_rule : null;
  const unchanged = Boolean(active && rule && sameAutoeditRule(rule,active));
  const needsExperimentalBridge = rule?.edits?.amount < 0 && state.bridge?.experimental_signed_amount_supported !== true;
  const needsTypedBridge = Boolean(rule?.field_types && state.bridge?.experimental_field_types_supported !== true);
  const blocked = !current || state.bridge?.ready !== true || state.bridge?.canAutoEdit !== true || state.bridgeBusy || awaiting || !hasEdits || !validPreview || needsExperimentalBridge || needsTypedBridge;
  view.arm.disabled = blocked || Boolean(active);
  view.arm.textContent = active ? 'Auto-edit ARMED' : 'Arm auto-edit + forward';
  view.apply.disabled = blocked || unchanged;
  view.apply.textContent = awaiting && config.pendingKind === 'apply' ? 'Applying…' : 'Apply changes';
  view.apply.title = 'Replace the armed configuration, or arm it if inactive. Only new matching requests use the new values; already-sent retries keep their original edit.';
  const putNote = config.command === 'laundering_put' ? 'Put amount is not transmitted; the inventory slot is read-only without its runtime catalog. ' : '';
  $('autoedit-reason').textContent = putNote + (error || (!live ? 'History/imports cannot arm live rules.' : !current ? 'Waiting for current bridge schema.' : state.bridge?.canAutoEdit !== true ? state.bridge?.autoeditReason || state.bridge?.reason || 'Waiting for Native autoedit readiness.' : !hasEdits ? 'Off · choose at least one explicit field override; all blank fields preserve actual arrival.' : !validPreview ? 'Waiting for local codec preview before arming.' : 'Ready to arm. Each matching actual arrival is edited and forwarded immediately, without a human hold.'));
  view.arm.title = $('autoedit-reason').textContent;
  if (config.previewError) $('autoedit-reason').textContent += ` Preview error: ${config.previewError}`;
  if (awaiting) $('autoedit-reason').textContent += ' Rule queued; awaiting its exact arming receipt, not a forwarding result.';
  else if (active) $('autoedit-reason').textContent = putNote + (unchanged ? 'ARMED · draft matches the active configuration. Waiting for future matching requests.' : `Draft changes are NOT APPLIED. The active rule still uses ${JSON.stringify(active.edits)}. Click Apply changes${!validPreview ? ' after the local codec preview finishes' : ''}.`);
  if (needsExperimentalBridge) $('autoedit-reason').textContent += ' Restart the updated bridge to enable experimental negative amounts.';
  if (needsTypedBridge) $('autoedit-reason').textContent += ' The updated automatic type-override bridge must be running before applying this experimental value.';
  if (!config.preview && !config.previewError) $('autoedit-config-preview').textContent = current && schema ? 'Configuration example preview pending local encoding. No request is held or sent.' : '';
  $('autoedit-active').textContent = current && state.bridge?.autoedit_rule ? `Native reports configured rule: ${state.bridge.autoedit_rule.command} · ${JSON.stringify(state.bridge.autoedit_rule.edits)} · ${state.bridge.autoedit_rule.continuous ? 'continuous' : 'next match once'}. Global mode: ${state.bridge.mode}. This does not prove any request was forwarded.` : 'No active automatic rule reported. Configuration alone does not arm or send.';
  if (!$('autoedit-actual-preview').textContent) $('autoedit-actual-preview').textContent = 'No actual on-arrival edit reported. Configuration example previews are separate.';
  if (current) {
    const events = (state.bridge.events || []).filter(event => event.session_id === state.session?.id);
    const actual = events.findLast(event => event.type === 'auto-edit-forwarded' && event.send_confirmed === true);
    const actualKey = actual && JSON.stringify(actual);
    if (actual && actualKey !== config.actualKey) {
      config.actualKey = actualKey;
      renderAutoeditComparison($('autoedit-actual-preview'), {...actual, mode:'actual-on-arrival'}, 'ACTUAL ON-ARRIVAL EDIT · NATIVE FORWARD ADMITTED');
    }
    const outcome = events.findLast(event => ['auto-edit-rejected','auto-edit-uncertain'].includes(event.type));
    if (outcome) $('autoedit-outcome').textContent = `${outcome.type} · ${outcome.token || 'token not supplied'} · ${outcome.error || outcome.reason || 'No confirmed forward admission.'} Application execution is not verified.`;
  }
  scheduleAutoeditPreview();
}

function installRecording(data, source, {keepStream = false} = {}) {
  if (!keepStream) { state.stream?.close(); state.stream = null; }
  clearTimeout(state.liveRenderTimer);
  state.liveRenderTimer = null;
  state.mode = data.mode === 'live' ? 'live' : 'design-preview';
  state.liveConnected = data.liveConnected === true;
  state.captureState = data.captureState || 'recorded';
  // Capture failure is a banner, not a snapshot-load failure: retained rows
  // and their local drafts remain inspectable instead of being covered.
  state.captureError = state.mode === 'live' ? data.error || null : null;
  state.totalSeen = data.totalSeen ?? data.packets.length;
  state.liveBuffer = state.mode === 'live' ? createLiveBuffer(data, data.bufferLimit || 5000) : null;
  state.bridge = null;
  state.bridgeEdits.clear();
  state.bridgeRevealed.clear();
  for (const view of state.bridgeViews.values()) view.row.remove();
  state.bridgeViews.clear();
  state.bridgeRequests.clear();
  state.bridgeRequestOps.clear(); state.autoedit.awaitingReceipt = null;
  state.autoedit.pendingRule=null;state.autoedit.pendingSession=null;state.autoedit.acceptedReceipt=null;
  clearTimeout(state.autoedit.previewTimer);
  state.autoedit.raw.clear(); state.autoedit.preview = null; state.autoedit.previewKey = null;
  state.autoedit.scheduledKey = null; state.autoedit.actualKey = null; state.autoedit.previewError = null;
  state.autoedit.previewSerial = (state.autoedit.previewSerial || 0) + 1;
  state.autoedit.schemaKey = null;
  $('autoedit-config-preview').replaceChildren(); $('autoedit-actual-preview').replaceChildren(); $('autoedit-outcome').textContent = '';
  state.generation++;
  state.selectionToken++;
  state.holdToken++;
  state.session = data.session;
  state.source = source;
  state.packets = data.packets;
  state.byId = new Map(data.packets.map(packet => [packet.id, packet]));
  state.details = new Map(data.packets.filter(packet => packet.payloadHex).map(packet => [packet.id, packet]));
  state.requests = new Map();
  state.drafts = new Map();
  state.invalid = new Map();
  state.queue = [];
  state.events = [];
  $('preview-result').textContent = 'No local preview run yet.';
  $('preview-result').classList.remove('ran');
  $('preview-result').title = '';
  $('bridge-receipt').textContent = '';
  state.selectedId = null;
  state.heldOnly = false;
  state.holdMatching = false;
  state.bulkBusy = false;
  state.loading = false;
  state.error = null;
  state.tab = 'parsed';
  state.target = 'payload';
  state.commandIndex = 0;
  const messageCounts = new Map(['laundering_put', 'laundering_take_dirty', 'laundering_take'].map(name => [name, 0]));
  for (const packet of state.packets) for (const label of new Set(packet.labels)) messageCounts.set(label, (messageCounts.get(label) || 0) + 1);
  state.messages = [...messageCounts].map(([name, total]) => ({name, count: total})).sort((a, b) => Number(b.name.startsWith('laundering_')) - Number(a.name.startsWith('laundering_')) || b.count - a.count || a.name.localeCompare(b.name));
  if (!state.messages.some(message => message.name === state.filters.message)) state.filters.message = 'all';
  renderSession();
  renderSidebar();
  syncFilterControls();
  refreshFilters(false);
  renderQueue();
  setTab('parsed');
  const initial = state.filtered.find(packet => packet.labels.some(label => label.startsWith('laundering_'))) || (state.mode === 'live' ? state.filtered.at(-1) : state.filtered[0]);
  if (initial) selectPacket(initial.id, {reveal: true});
  else clearInspector(state.mode === 'live' ? 'Waiting for real packets from the current capture. No recording is replayed.' : 'No packets match the saved filters.');
  restoreRestartConfig();
  renderBridge();
}
function captureIsLive() {
  return state.mode === 'live' && state.liveConnected && state.streamState === 'connected';
}
function renderSession() {
  const session = state.session;
  const connected = captureIsLive();
  const retained = state.mode === 'live' && !connected && state.packets.length > 0;
  $('total-count').textContent = state.mode === 'live' ? `${count(state.totalSeen)} seen` : count(state.packets.length);
  $('source-select').value = state.mode === 'live' ? 'live' : state.source === 'local' ? 'local' : 'history';
  $('session-short-title').textContent = state.mode === 'live' ? retained ? 'ROB · retained capture' : 'ROB · current capture' : state.source === 'local' ? 'Local · imported run' : 'ROB · recorded history';
  $('session-date').textContent = `${utcDate(session.startUtc)} · UTC`;
  const duration = Number.isFinite(session.durationSeconds) ? `${session.durationSeconds.toFixed(3)}s` : 'duration unknown';
  $('recording-context').textContent = state.mode === 'live' ? `${count(state.packets.length)} ${retained ? 'retained' : 'buffered'} / ${count(state.totalSeen)} seen · ${state.captureState}` : `${duration} recording · ${session.remote || 'UDP flow'}`;
  $('status-source').textContent = state.mode === 'live' ? `${retained ? 'Retained current capture' : 'Current capture'} · ${state.streamState} · ${session.id || 'waiting for parent'}` : state.source === 'local' ? 'Imported JSONL · browser memory only' : 'Explicit recorded history · not live';
  $('capture-badge').textContent = state.mode === 'live' ? connected ? 'LIVE CAPTURE' : `CAPTURE · ${state.captureState.toUpperCase()}` : 'RECORDED HISTORY';
  $('status-mode').textContent = state.mode === 'live' ? connected ? 'LIVE CAPTURE' : `CAPTURE ${state.captureState.toUpperCase()}${retained ? ' · RETAINED' : ''}` : 'RECORDED HISTORY';
  $('notice-mode').textContent = state.mode === 'live' ? connected ? 'LIVE SOURCE' : `CAPTURE ${state.captureState.toUpperCase()}` : 'HISTORY';
  $('notice-text').textContent = state.mode === 'live' ? state.captureError || !connected ? `Capture ${state.captureState}${state.captureError ? `: ${state.captureError}` : '; no active feed verified'}. ${retained ? 'Buffered rows are retained for inspection; no playback.' : 'Waiting for a current capture feed; no recorded history is substituted.'}` : 'Actual capture stream. Auto-edit requires an explicitly armed parsed rule; manual forwarding requires a genuine held request.' : 'Recorded bytes; drafts and Play are local only. No replay.';
  $('capabilities-button').replaceChildren(node('span', 'status-dot neutral'), document.createTextNode(state.mode === 'live' ? 'Capture / bridge status' : 'Recorded history · no replay'));

}
function renderSidebar() {
  for (const preset of ['all', 'laundering', 'named', 'control']) {
    const total = filterPackets(state.packets, {preset}).length;
    document.querySelector(`[data-count="${preset}"]`).textContent = count(total);
  }
  const messageList = document.createDocumentFragment();
  const options = document.createDocumentFragment();
  const all = node('option', '', 'Any message name');
  all.value = 'all';
  options.append(all);
  for (const message of state.messages) {
    const option = node('option', '', `${message.name} · ${count(message.count)}`);
    option.value = message.name;
    options.append(option);
    const item = button('', `message-button${message.name.startsWith('laundering_') ? ' named' : ''}`, () => {
      state.filters.message = state.filters.message === message.name ? 'all' : message.name;
      state.filters.preset = 'all';
      state.heldOnly = false;
      syncFilterControls();
      refreshFilters(true);
    });
    item.dataset.message = message.name;
    item.title = `${message.name} · ${count(message.count)} matching datagrams. Labels may overlap.`;
    item.append(node('span', 'message-dot'), node('span', 'message-name', message.name), node('span', 'message-count', count(message.count)));
    messageList.append(item);
  }
  if (!state.messages.length) messageList.append(node('span', 'sidebar-empty', 'No established named messages.'));
  $('message-list').replaceChildren(messageList);
  $('message-select').replaceChildren(options);
}
function syncFilterControls() {
  $('search-input').value = state.filters.query;
  $('preset-select').value = state.filters.preset;
  $('message-select').value = state.filters.message;
  $('direction-select').value = state.filters.direction;
  for (const element of document.querySelectorAll('[data-preset]')) element.classList.toggle('active', element.dataset.preset === state.filters.preset && state.filters.message === 'all' && !state.heldOnly);
  for (const element of document.querySelectorAll('[data-message]')) element.classList.toggle('active', element.dataset.message === state.filters.message);
  $('nav-held').classList.toggle('active', state.heldOnly);
  $('nav-workbench').classList.toggle('active', !state.heldOnly);
  $('nav-held').setAttribute('aria-current', state.heldOnly ? 'page' : 'false');
  $('nav-workbench').setAttribute('aria-current', state.heldOnly ? 'false' : 'page');
}
function refreshFilters(selectFirst = true, {preserveScroll = false} = {}) {
  state.filtered = filterPackets(state.packets, {...state.filters, heldOnly: state.heldOnly, heldIds: heldIds()});
  const filtered = state.filtered.length !== state.packets.length || state.heldOnly || state.filters.query || state.filters.preset !== 'all' || state.filters.message !== 'all' || state.filters.direction !== 'all';
  $('filtered-count').textContent = count(state.filtered.length);
  $('filter-caption').textContent = state.mode === 'live' ? `of ${count(state.packets.length)} buffered · ${count(state.totalSeen)} total seen` : filtered ? `of ${count(state.packets.length)} recorded packets` : 'packets in recording';
  $('clear-filters').hidden = !filtered;
  $('held-filter-badge').hidden = !state.heldOnly;
  $('packet-table').setAttribute('aria-rowcount', String(state.filtered.length + 1));
  if (!preserveScroll) $('packet-scroll').scrollTop = 0;
  syncFilterControls();
  renderRows();
  renderTableEmpty();
  updateSelectionCaption();
  persistPreferences();
  if (selectFirst && state.filtered.length && !state.filtered.some(packet => packet.id === state.selectedId)) selectPacket(state.filtered[0].id);
  if (state.holdMatching) holdFiltered();
}
function clearFilters() {
  state.filters = {query: '', preset: 'all', message: 'all', direction: 'all'};
  state.heldOnly = false;
  syncFilterControls();
  refreshFilters(true);
  revealSelection();
}
function renderTableEmpty() {
  const empty = $('table-empty');
  if (!state.loading && !state.error && state.filtered.length) { empty.hidden = true; return; }
  empty.hidden = false;
  const fragment = document.createDocumentFragment();
  if (state.loading) {
    fragment.append(node('span', 'loading-line'), node('h3', '', 'Opening packet source'), node('p', '', 'Reading the selected source from the local server.'));
  } else if (state.error) {
    fragment.append(icon('file'), node('h3', '', 'Packet source unavailable'), node('p', '', state.error), button('Retry selected source', 'button subtle', () => loadRecording($('source-select').value)), button('Open recorded history explicitly', 'text-button', () => loadRecording('history')));
  } else {
    fragment.append(icon(state.heldOnly ? 'pin' : 'search'), node('h3', '', state.heldOnly ? 'No local held copies in this view' : state.mode === 'live' && !state.packets.length ? 'Waiting for real live packets' : 'No matching packets'), node('p', '', state.mode === 'live' ? 'Only the current capture is shown. Check capture / bridge status; historical traffic is never replayed here.' : 'Try another name, direction or endpoint in this recorded history.'), button('Clear filters', 'button subtle', clearFilters));
  }
  empty.replaceChildren(fragment);
}
function rowHeight() { return state.preferences.density === 'compact' ? 33 : 35; }
function renderRows() {
  const scroll = $('packet-scroll');
  if (!scroll) return;
  const range = virtualWindow(state.filtered.length, scroll.scrollTop, scroll.clientHeight || 400, rowHeight());
  $('packet-table').querySelector('.table-header').style.transform = `translateX(${-scroll.scrollLeft}px)`;
  $('virtual-spacer').style.height = `${range.totalHeight}px`;
  $('packet-rows').style.transform = `translateY(${range.offset}px)`;
  const fragment = document.createDocumentFragment();
  const held = heldIds();
  for (let index = range.start; index < range.end; index++) {
    const packet = state.filtered[index];
    const row = node('div', `packet-row packet-columns${packet.labels.length ? ' named' : ''}${packet.labels.some(label => label.startsWith('laundering_')) ? ' laundering' : ''}${state.selectedId === packet.id ? ' selected' : ''}`);
    row.id = `packet-row-${packet.id}`;
    row.dataset.testid = row.id;
    row.dataset.packetId = String(packet.id);
    row.setAttribute('role', 'row');
    row.setAttribute('aria-selected', String(state.selectedId === packet.id));
    row.setAttribute('aria-rowindex', String(index + 2));
    const command = packet.commands[0];
    const heldDraft = state.queue.find(draft => draft.packetId === packet.id);
    const cells = [node('span', 'cell-id', String(packet.id).padStart(4, '0')), node('span', 'cell-time', utcClock(packet.timeUtc)), node('span', `cell-dir ${packet.direction}`), node('span', 'cell-label', packet.label || command?.name || 'UDP payload'), node('span', 'cell-number', command?.channel ?? '—'), node('span', 'cell-number', command?.reliableSequence ?? '—'), node('span', 'cell-number', packet.bytes), node('span', `cell-state${held.has(packet.id) ? ' held' : ''}`, held.has(packet.id) ? (heldDraft.edited ? 'EDITED' : 'COPY') : state.mode === 'live' ? captureIsLive() ? 'LIVE' : 'RETAINED' : 'REC')];
    cells[2].append(node('span', 'dir-arrow', packet.direction === 'out' ? '↑' : '↓'), document.createTextNode(packet.direction === 'out' ? 'OUT' : 'IN'));
    cells[3].title = `${packet.labels.join(', ') || 'No established application name'} · ${packet.commands.map(command => command.name).join(', ')}`;
    cells[1].title = `${packet.timeUtc} · +${packet.elapsed.toFixed(6)} seconds`;
    cells[7].title = held.has(packet.id) ? 'Held in the local preview queue. No interception or traffic sending.' : 'Original recorded packet. Checksum unverified.';
    for (const cell of cells) cell.setAttribute('role', 'gridcell');
    row.append(...cells);
    fragment.append(row);
  }
  $('packet-rows').replaceChildren(fragment);
  const active = $(`packet-row-${state.selectedId}`);
  if (active) $('packet-table').setAttribute('aria-activedescendant', active.id);
  else $('packet-table').removeAttribute('aria-activedescendant');
}
function revealSelection() {
  const index = state.filtered.findIndex(packet => packet.id === state.selectedId);
  if (index < 0) return;
  const scroll = $('packet-scroll');
  const top = index * rowHeight();
  if (top < scroll.scrollTop || top + rowHeight() > scroll.scrollTop + scroll.clientHeight) scroll.scrollTop = Math.max(0, top - Math.floor((scroll.clientHeight || 400) / 2));
  renderRows();
}
function updateSelectionCaption() {
  const packet = summaryPacket();
  if (!packet) { $('selection-caption').textContent = 'No packet selected'; return; }
  const visible = state.filtered.some(item => item.id === packet.id);
  $('selection-caption').textContent = `Packet #${packet.id} · ${packet.bytes} bytes${visible ? ` · +${packet.elapsed.toFixed(3)}s` : ' · outside current filter'}`;
}
function disableInspector(disabled) {
  for (const id of ['copy-hex', 'hold-selected', 'edit-target', 'payload-editor', 'queue-save', 'reset-original', 'edit-focus']) $(id).disabled = disabled;
}
function clearInspector(message) {
  disableInspector(true);
  $('inspector-title').textContent = 'PACKET INSPECTOR';
  $('inspector-label').textContent = 'Select a packet';
  $('inspector-subtitle').textContent = 'Captured bytes. Draft changes are local only.';
  $('inspector-loading').textContent = message;
  $('inspector-loading').hidden = false;
  for (const tab of ['parsed', 'hex', 'diff']) $(`panel-${tab}`).replaceChildren();
  $('payload-editor').value = '';
  $('editor-validation').textContent = 'No recorded packet selected.';
  $('editor-validation').className = 'editor-validation';
  $('hex-byte-count').textContent = '';
  $('draft-badge').hidden = true;
  $('diff-count').hidden = true;
}
async function selectPacket(id, {reveal = false, inspect = false} = {}) {
  if (!state.byId.has(id)) return;
  state.selectedId = id;
  state.commandIndex = 0;
  state.target = 'payload';
  const token = ++state.selectionToken;
  renderRows();
  renderQueue();
  updateSelectionCaption();
  const packet = summaryPacket();
  $('inspector-title').textContent = `PACKET #${id}`;
  $('inspector-label').textContent = packet.label || packet.commands[0]?.name || 'UDP payload';
  $('inspector-subtitle').textContent = `${packet.direction === 'out' ? '↑ Outbound' : '↓ Inbound'} · ${packet.bytes} bytes · ${utcClock(packet.timeUtc)} UTC`;
  if (inspect) document.querySelector('.main').classList.add('inspecting');
  if (reveal) revealSelection();
  disableInspector(true);
  $('inspector-loading').textContent = 'Reading captured packet and command semantics…';
  $('inspector-loading').hidden = false;
  for (const tab of ['parsed', 'hex', 'diff']) $(`panel-${tab}`).hidden = true;
  try {
    const detail = await getDetail(id);
    if (token !== state.selectionToken) return;
    if (!state.drafts.has(id)) state.drafts.set(id, createDraft(detail));
    const invalid = state.invalid.get(id);
    if (invalid) { state.target = invalid.target; state.commandIndex = invalid.commandIndex; }
    disableInspector(false);
    $('inspector-loading').hidden = true;
    renderInspector(true);
    setTab(state.tab);
  } catch (error) {
    if (token !== state.selectionToken) return;
    $('inspector-loading').replaceChildren(node('p', '', `Unable to inspect recorded packet: ${error.message}`), button('Retry packet', 'button subtle', () => selectPacket(id)));
    $('inspector-loading').hidden = false;
    toast(error.message, true);
  }
}
function setTab(tab, focus = false) {
  state.tab = tab;
  for (const name of ['parsed', 'hex', 'diff']) {
    const active = name === tab;
    $(`tab-${name}`).setAttribute('aria-selected', String(active));
    $(`tab-${name}`).tabIndex = active ? 0 : -1;
    $(`panel-${name}`).hidden = !active || !currentDraft() || !$('inspector-loading').hidden;
  }
  if (focus) $(`tab-${tab}`).focus();
}
function kvList(entries, className = '') {
  const list = node('dl', `kv-list${className ? ` ${className}` : ''}`);
  for (const [label, value, kind, note] of entries) {
    const description = node('dd', kind || '');
    if (value instanceof Node) description.append(value);
    else description.textContent = value === null || value === undefined ? 'Not present' : String(value);
    if (note) description.append(node('span', 'inline-note', note));
    list.append(node('dt', '', label), description);
  }
  return list;
}
function statusLabel(text, unverified = false) {
  const element = node('span', `status-label${unverified ? ' unverified' : ''}`);
  element.append(node('span', 'status-dot'), document.createTextNode(text));
  return element;
}
function parsedGroup(key, title, meta, open, children) {
  const details = node('details', 'parsed-group');
  details.dataset.group = key;
  details.open = open;
  const summary = node('summary', '', title);
  summary.append(node('span', 'group-meta', meta));
  details.append(summary, ...children);
  return details;
}
function renderParsed() {
  const detail = currentDetail();
  const draft = currentDraft();
  if (!detail || !draft) return;
  const previousOpen = new Map([...$('panel-parsed').querySelectorAll('[data-group]')].map(element => [element.dataset.group, element.open]));
  const semanticCommands = detail.semanticCommands?.length ? detail.semanticCommands : (detail.labels.length ? detail.labels : [null]).map(command => ({command, complete: false, arguments: [], state: 'unsupported', reason: command ? 'Named command observed; semantic codec has not proven its arguments.' : 'No supported application command in this packet.', amount: {value: null, reason: 'No proven amount field.'}}));
  const items = [];
  for (const semantic of semanticCommands) {
    const block = node('div', 'command-block semantic-command');
    block.append(kvList([['Command', semantic.command || 'Transport control / unknown application']]));
    const args = semanticArguments(semantic);
    if (args.length) {
      const fields = node('div', 'semantic-fields');
      for (const argument of args) {
        const field = node('label', 'semantic-field');
        field.append(node('span', '', `${argument.name} · ${argument.type || 'type unknown'}`));
        if (argument.editable && !draft.edited && semanticCommands.length === 1) {
          const input = node('input', 'semantic-argument');
          input.type = 'text'; input.inputMode = 'numeric';
          input.value = draft.semanticEdits?.[argument.name] ?? argument.value;
          input.setAttribute('aria-label', `Local draft ${argument.name}`);
          input.addEventListener('change', () => {
            try {
              state.drafts.set(state.selectedId, applySemanticEdit(currentDraft(), semantic, argument.name, input.value));
              input.setAttribute('aria-invalid', 'false');
              toast('Typed local proposal saved. Bytes are not encoded or sent. Use a current bridge-held request for live edits.');
              renderInspector(false);
            } catch (error) { input.setAttribute('aria-invalid', 'true'); input.title = error.message; toast(error.message, true); }
          });
          field.append(input);
        } else field.append(node('code', argument.value === null || argument.value === undefined ? 'unknown' : '', argument.value === null || argument.value === undefined ? 'Not decoded' : displayFieldValue(argument.value)));
        if (argument.reason || argument.source) field.append(node('small', '', argument.reason || argument.source));
        fields.append(field);
      }
      block.append(fields);
    } else block.append(node('p', 'application-note', 'Arguments are not decoded. No entity, slot, or money value is invented from transport bytes.'));
    const amount = semantic.amount;
    const commandSemanticPresentation = semanticSummary(semantic);
    if (commandSemanticPresentation.showAmount) block.append(kvList([['Amount', commandSemanticPresentation.amount, commandSemanticPresentation.amountUnknown ? 'unknown' : '', amount?.reason || amount?.source || 'No independent amount evidence.']]));
    block.append(kvList([['Schema', commandSemanticPresentation.schema], ['Decode status', semantic.reason || (semantic.complete ? 'Decoded from packet bytes.' : 'Partial; unresolved arguments remain unknown.')]]));
    if (draft.edited) block.append(node('p', 'invalid-preview-note', 'Semantics above describe the captured original, not the raw-byte-edited draft. Re-decoding edited bytes is not assumed.'));
    if (Object.keys(draft.semanticEdits || {}).length) block.append(node('p', 'application-note', `Local typed proposal (not encoded): ${JSON.stringify(draft.semanticEdits)}. This cannot release or replay a recorded packet.`));
    const evidence = semantic.evidence;
    if (evidence && (Array.isArray(evidence) ? evidence.length : true)) block.append(parsedGroup(`evidence-${semantic.commandIndex || 0}`, 'SCHEMA EVIDENCE', '', false, [node('pre', 'semantic-evidence', typeof evidence === 'string' ? evidence : JSON.stringify(evidence, null, 2))]));
    items.push(block);
  }
  const commandGroup = parsedGroup('command', 'COMMAND', semanticCommands.map(item => item.command).filter(Boolean).join(' · ') || 'not decoded', previousOpen.get('command') ?? true, items);
  const diagnostics = parsedGroup('diagnostics', 'TECHNICAL DIAGNOSTICS', `UDP · ${draft.payloadHex.length / 2} B · ENet`, previousOpen.get('diagnostics') ?? false, [kvList([['Source', detail.source], ['Destination', detail.destination], ['Captured UTC', detail.timeUtc], ['Capture session', detail.captureSessionId || state.session.id], ['Checksum', 'Unverified; original captured field'], ['Data origin', state.mode === 'live' ? 'Current capture buffer' : 'Explicit recorded history']]), node('pre', 'semantic-evidence', JSON.stringify(draft.parsed, null, 2))]);
  $('panel-parsed').replaceChildren(commandGroup, diagnostics);
}
function makeHexLine(bytes, offset, {ascii = true, side = 'after', parsed = null} = {}) {
  const line = node('div', 'hex-line');
  line.append(node('span', 'hex-offset', offset.toString(16).padStart(4, '0')));
  let readable = '';
  for (let index = 0; index < 12; index++) {
    const byte = bytes[index];
    const value = byte ? byte[side] : null;
    let kind = '';
    if (byte?.changed) kind = side === 'before' ? ' removed' : ' changed';
    else if (parsed && byte) {
      const checksumStart = parsed.has_sent_time ? 4 : 2;
      if (byte.offset >= checksumStart && byte.offset < parsed.header_bytes) kind = ' checksum';
      else if (parsed.commands.some(command => byte.offset >= command.offset + command.header_bytes && byte.offset < command.offset + command.header_bytes + command.data_length)) kind = ' application';
    }
    const cell = node('span', `hex-byte${kind}`, value ?? (byte ? '··' : ''));
    if (byte) cell.title = `Byte ${byte.offset} · 0x${byte.offset.toString(16)}${byte.changed ? ` · ${byte.before ?? 'absent'} → ${byte.after ?? 'absent'} (local draft)` : ''}`;
    line.append(cell);
    if (value) {
      const character = parseInt(value, 16);
      readable += character >= 32 && character <= 126 ? String.fromCharCode(character) : '·';
    }
  }
  if (ascii) line.append(node('span', 'hex-ascii', readable));
  return line;
}
function renderHex() {
  const draft = currentDraft();
  if (!draft) return;
  const diff = byteDiff(draft.originalHex, draft.payloadHex);
  const fragment = document.createDocumentFragment();
  const top = node('div', 'view-topline');
  top.append(node('span', '', draft.edited ? 'Local draft · UDP payload' : 'Original recorded UDP payload'), node('code', '', `${count(draft.payloadHex.length / 2)} B`));
  const legend = node('div', 'hex-legend');
  for (const [text, kind] of [['Frame', ''], ['Recorded checksum', 'checksum'], ['Application', 'application']]) {
    const label = node('span');
    label.append(node('i', `legend-square ${kind}`), document.createTextNode(text));
    legend.append(label);
  }
  fragment.append(top, legend);
  const grid = node('div', 'hex-grid');
  for (let offset = 0; offset < Math.min(diff.length, HEX_RENDER_LIMIT); offset += 12) grid.append(makeHexLine(diff.slice(offset, offset + 12), offset, {parsed: draft.parsed}));
  fragment.append(grid, node('p', 'hex-caption', `Offsets are UDP-payload byte offsets. ${draft.edited ? 'Highlighted bytes belong to the local draft. ' : ''}The checksum field is displayed, not verified or recalculated.`));
  if (diff.length > HEX_RENDER_LIMIT) fragment.append(node('p', 'view-note', `Showing the first ${count(HEX_RENDER_LIMIT)} of ${count(diff.length)} bytes. Copy hex includes the complete payload.`));
  if (state.invalid.has(state.selectedId)) fragment.prepend(node('p', 'invalid-preview-note', 'Editor input is invalid. Showing the last valid local draft.'));
  $('panel-hex').replaceChildren(fragment);
}
function renderDiff() {
  const draft = currentDraft();
  if (!draft) return;
  const diff = byteDiff(draft.originalHex, draft.payloadHex);
  const changes = diff.filter(byte => byte.changed).length;
  const fragment = document.createDocumentFragment();
  if (state.invalid.has(state.selectedId)) fragment.append(node('p', 'invalid-preview-note', 'Editor input is invalid. This comparison shows the last valid local draft, not the invalid text.'));
  if (!changes) {
    fragment.append(node('h4', 'diff-empty', 'Original bytes, unchanged.'), node('p', '', 'Choose an edit target below. Valid local edits appear here byte for byte; the recording is never modified.'));
  } else {
    const summary = node('div', 'diff-summary');
    summary.append(node('span', '', count(changes)), document.createTextNode(`changed byte${changes === 1 ? '' : 's'} · original → local draft`));
    fragment.append(summary);
    let rendered = 0;
    for (let offset = 0; offset < diff.length; offset += 12) {
      const slice = diff.slice(offset, offset + 12);
      if (!slice.some(byte => byte.changed)) continue;
      if (rendered >= HEX_RENDER_LIMIT) break;
      const pair = node('div', 'diff-pair');
      pair.append(node('div', 'diff-side-label', 'RECORDED ORIGINAL'), makeHexLine(slice, offset, {ascii: false, side: 'before'}), node('div', 'diff-side-label after', 'LOCAL DRAFT'), makeHexLine(slice, offset, {ascii: false, side: 'after'}));
      fragment.append(pair);
      rendered += slice.length;
    }
    if (changes > HEX_RENDER_LIMIT) fragment.append(node('p', 'view-note', 'Large diff: only the first 4,096 changed-range bytes are displayed. All bytes are validated.'));
    fragment.append(node('p', 'view-note', 'No automatic sequence, application-counter or checksum maintenance occurs. These are local byte edits, not a sendable packet.'));
  }
  $('panel-diff').replaceChildren(fragment);
  $('diff-count').hidden = !changes;
  $('diff-count').textContent = changes;
}
function editValue(draft, target, commandIndex) {
  const parsed = draft.parsed;
  const command = parsed.commands[commandIndex];
  if (target === 'payload') return formattedHex(draft.payloadHex);
  if (target === 'sequence') return String(command.reliable_sequence);
  if (target === 'sentTime') return String(parsed.sent_time);
  if (target === 'appCounter') return String(parseInt(command.application.data_hex.slice(2, 10).match(/../g).reverse().join(''), 16));
  return '';
}
function renderEditor() {
  const draft = currentDraft();
  if (!draft) return;
  state.commandIndex = Math.max(0, Math.min(state.commandIndex, draft.parsed.commands.length - 1));
  const command = draft.parsed.commands[state.commandIndex];
  const targets = $('edit-target').options;
  for (const option of targets) {
    option.disabled = option.value === 'appCounter' ? !command?.application?.label : option.value === 'sentTime' ? !draft.parsed.has_sent_time : false;
    if (option.value === 'appCounter') option.title = command?.application?.label ? 'Local u32 LE edit at the observed offset. Counter semantics unproven.' : 'Location not established for this application payload.';
    if (option.value === 'sentTime') option.title = draft.parsed.has_sent_time ? 'Local edit to the recorded 16-bit ENet sent time.' : 'Sent time is absent from this recorded packet.';
  }
  if ([...targets].find(option => option.value === state.target)?.disabled) state.target = 'payload';
  $('edit-target').value = state.target;
  const commands = document.createDocumentFragment();
  draft.parsed.commands.forEach((command, index) => {
    const option = node('option', '', `Command ${index + 1} · ch ${command.channel}`);
    option.value = index;
    commands.append(option);
  });
  $('command-select').replaceChildren(commands);
  $('command-select').value = state.commandIndex;
  $('command-select').hidden = draft.parsed.commands.length < 2 || state.target === 'payload' || state.target === 'sentTime';
  const invalid = state.invalid.get(state.selectedId);
  $('payload-editor').value = invalid && invalid.target === state.target ? invalid.value : editValue(draft, state.target, state.commandIndex);
  $('payload-editor').classList.toggle('numeric', state.target !== 'payload');
  $('payload-editor').inputMode = state.target === 'payload' ? 'text' : 'numeric';
  $('editor-label').textContent = `${$('edit-target').selectedOptions[0].textContent} · local draft only`;
  renderEditorValidation();
}
function renderEditorValidation() {
  const draft = currentDraft();
  if (!draft) return;
  const invalid = state.invalid.get(state.selectedId);
  const validation = $('editor-validation');
  $('payload-editor').setAttribute('aria-invalid', String(Boolean(invalid)));
  if (invalid) {
    validation.className = 'editor-validation invalid';
    validation.replaceChildren(icon('close', true), document.createTextNode(invalid.error));
  } else {
    const changes = byteDiff(draft.originalHex, draft.payloadHex).filter(byte => byte.changed).length;
    validation.className = 'editor-validation valid';
    validation.replaceChildren(icon('check', true), document.createTextNode(`Valid framing · ${draft.payloadHex.length / 2} bytes · ${changes ? `${changes} local byte change${changes === 1 ? '' : 's'}` : 'original bytes'}`));
  }
  $('queue-save').disabled = Boolean(invalid) || state.bulkBusy;
  const saved = state.queue.find(held => held.packetId === state.selectedId);
  $('queue-save').replaceChildren(icon('pin', true), document.createTextNode(saved ? 'Update held draft' : 'Save to held queue'));
  $('queue-save').title = invalid ? 'Correct the invalid input or reset to original bytes before saving.' : 'Save this valid local draft into the held preview queue. No data is sent.';
}
function renderInspector(includeEditor = false) {
  const draft = currentDraft();
  const packet = summaryPacket();
  if (!draft || !packet) return;
  const scroll = $('inspector-content').scrollTop;
  $('inspector-title').textContent = `PACKET #${packet.id}`;
  $('inspector-label').textContent = currentDetail()?.semanticCommands?.find(command => command.command)?.command || packet.label || 'Unknown application';
  $('inspector-subtitle').replaceChildren(node('span', 'direction-badge', packet.direction === 'out' ? '↑ Outbound' : '↓ Inbound'), document.createTextNode(`${draft.payloadHex.length / 2} bytes · ${utcClock(packet.timeUtc)} UTC`));
  $('hex-byte-count').textContent = `${draft.payloadHex.length / 2} B`;
  $('draft-badge').hidden = !draft.edited && !state.invalid.has(packet.id);
  $('draft-badge').textContent = state.invalid.has(packet.id) ? 'INVALID INPUT' : 'LOCAL DRAFT';
  const held = state.queue.some(item => item.packetId === packet.id);
  $('hold-selected').setAttribute('aria-pressed', String(held));
  $('hold-selected').setAttribute('aria-label', held ? 'Remove selected packet from held queue' : 'Hold selected packet');
  $('hold-selected').title = held ? 'Remove from local held queue · H' : 'Hold selected packet locally · H';
  renderParsed();
  renderHex();
  renderDiff();
  if (includeEditor) renderEditor();
  else renderEditorValidation();
  setTab(state.tab);
  $('inspector-content').scrollTop = scroll;
  renderQueue();
}
function onEditorInput() {
  const draft = currentDraft();
  if (!draft) return;
  try {
    const next = applyEdit(draft, state.target, $('payload-editor').value, state.commandIndex);
    state.drafts.set(state.selectedId, next);
    state.invalid.delete(state.selectedId);
    if (state.commandIndex >= next.parsed.commands.length) state.commandIndex = 0;
  } catch (error) {
    state.invalid.set(state.selectedId, {target: state.target, value: $('payload-editor').value, error: error.message, commandIndex: state.commandIndex});
  }
  renderInspector(false);
}
function switchEditTarget(target, commandIndex = state.commandIndex) {
  if (state.invalid.has(state.selectedId)) {
    state.invalid.delete(state.selectedId);
    toast('Invalid editor text discarded. The last valid local draft was kept.');
  }
  state.target = target;
  state.commandIndex = commandIndex;
  renderEditor();
  renderInspector(false);
}
function focusEditor() {
  if (!currentDraft()) { toast('Select a recorded packet first.'); return; }
  document.querySelector('.main').classList.add('inspecting');
  $('payload-editor').focus();
  if (state.target !== 'payload') $('payload-editor').select();
}
function resetOriginal() {
  const detail = currentDetail();
  if (!detail) return;
  const draft = createDraft(detail);
  state.drafts.set(state.selectedId, draft);
  state.invalid.delete(state.selectedId);
  if (state.queue.some(item => item.packetId === state.selectedId)) state.queue = queueAction(state.queue, {type: 'save', draft});
  renderInspector(true);
  renderRows();
  toast('Original recorded bytes restored in the editor and held copy. Nothing was sent.');
}
function saveSelected({quiet = false} = {}) {
  const draft = currentDraft();
  if (!draft || !$('inspector-loading').hidden) { toast('Select a packet and wait for its recorded bytes to load.'); return false; }
  if (state.invalid.has(state.selectedId)) { toast('Correct the invalid editor input or reset to original before saving.', true); return false; }
  try {
    state.queue = queueAction(state.queue, {type: 'save', draft});
    renderInspector(false);
    renderRows();
    if (state.heldOnly) refreshFilters(false);
    if (!quiet) toast(`Packet #${draft.packetId} saved to the local held queue. No traffic sent.`);
    return true;
  } catch (error) { toast(error.message, true); return false; }
}
function removeHeld(id) {
  state.queue = queueAction(state.queue, {type: 'remove', packetId: id});
  state.holdMatching = false;
  state.holdToken++;
  state.bulkBusy = false;
  if (state.heldOnly) refreshFilters(true);
  renderQueue();
  renderRows();
  if (currentDraft()) renderInspector(false);
}
function toggleSelectedHold() {
  if (state.queue.some(draft => draft.packetId === state.selectedId)) {
    removeHeld(state.selectedId);
    toast(`Packet #${state.selectedId} removed from the local queue.`);
  } else saveSelected();
}
async function holdFiltered() {
  if (!state.holdMatching) return;
  const matching = [...state.filtered];
  const union = new Set([...state.queue.map(draft => draft.packetId), ...matching.map(packet => packet.id)]);
  if (!matching.length || union.size > MAX_HELD) {
    state.holdMatching = false;
    state.bulkBusy = false;
    state.holdToken++;
    renderQueue();
    toast(!matching.length ? 'No matching packets to hold. Change the filters first.' : `Narrow the filter first. Matching packets plus the held queue exceed the ${MAX_HELD}-packet local preview limit.`, true);
    return;
  }
  const token = ++state.holdToken;
  const generation = state.generation;
  state.bulkBusy = true;
  renderQueue();
  const pending = matching.filter(packet => !state.queue.some(draft => draft.packetId === packet.id));
  let index = 0;
  const collected = new Map();
  try {
    await Promise.all(Array.from({length: Math.min(4, pending.length)}, async () => {
      while (index < pending.length && token === state.holdToken) {
        const packet = pending[index++];
        const detail = await getDetail(packet.id);
        if (token !== state.holdToken || generation !== state.generation) return;
        if (state.invalid.has(packet.id)) throw new Error(`Packet #${packet.id} has invalid editor input. Correct or reset it first.`);
        collected.set(packet.id, state.drafts.get(packet.id) || createDraft(detail));
      }
    }));
    if (token !== state.holdToken || generation !== state.generation) return;
    let queue = state.queue;
    for (const packet of pending) if (collected.has(packet.id)) queue = queueAction(queue, {type: 'save', draft: collected.get(packet.id)});
    state.queue = queue;
    state.bulkBusy = false;
    renderQueue();
    renderRows();
    if (currentDraft()) renderInspector(false);
    if (pending.length) toast(`${pending.length} matching recorded packet${pending.length === 1 ? '' : 's'} held locally. This is not live interception.`);
  } catch (error) {
    if (token !== state.holdToken) return;
    state.holdMatching = false;
    state.bulkBusy = false;
    renderQueue();
    toast(`Matching hold was not applied: ${error.message}`, true);
  }
}
function renderQueue() {
  $('queue-count').textContent = count(state.queue.length);
  $('rail-held-count').textContent = state.queue.length;
  $('rail-held-count').hidden = !state.queue.length;
  $('queue-clear').disabled = !state.queue.length || state.bulkBusy;
  const blocked = queuedDirty();
  $('queue-play').disabled = !state.queue.length || state.bulkBusy || blocked;
  $('queue-play').title = state.bulkBusy ? 'Wait for matching recorded packets to finish loading.' : blocked ? 'Save unsaved held-draft edits or reset invalid input before previewing.' : !state.queue.length ? 'Save a recorded packet to the held queue first.' : 'Validate the saved local drafts and log a preview. Never sends traffic. · Ctrl+Enter';
  $('hold-matching').setAttribute('aria-checked', String(state.holdMatching));
  $('hold-matching').setAttribute('aria-busy', String(state.bulkBusy));
  $('hold-matching').lastElementChild.textContent = state.bulkBusy ? 'Reading matches…' : 'Copy matching';
  $('pipeline-parsed').classList.toggle('ready', Boolean(state.queue.length));
  $('pipeline-draft').classList.toggle('ready', Boolean(state.queue.length) && !blocked);
  const draftStep = state.queue.some(held => state.invalid.has(held.packetId)) ? 'Draft invalid' : blocked ? 'Draft unsaved' : state.queue.length ? 'Draft valid' : 'Draft awaiting';
  $('pipeline-draft').replaceChildren(node('span', 'pipeline-dot'), document.createTextNode(draftStep));
  $('pipeline-parsed').title = state.queue.length ? 'Recorded ENet framing parsed locally. This does not verify checksums.' : 'Awaiting a held packet.';
  $('pipeline-draft').title = blocked ? 'Unsaved or invalid local edits need attention.' : state.queue.length ? 'Held draft hex and framing are locally valid.' : 'Awaiting a held draft.';
  const fragment = document.createDocumentFragment();
  if (!state.queue.length) {
    const empty = node('div', 'queue-empty');
    const mark = node('span', 'empty-pin');
    mark.append(icon('pin'));
    const text = node('span', '', 'Keep a packet within reach.');
    const small = node('small');
    small.append(document.createTextNode('Select a row and press '), node('kbd', '', 'H'), document.createTextNode(', or edit a draft and save it here.'));
    text.append(small);
    empty.append(mark, text);
    fragment.append(empty);
  } else {
    state.queue.forEach(draft => {
      const item = node('div', `queue-item${state.selectedId === draft.packetId ? ' selected' : ''}`);
      item.dataset.heldId = draft.packetId;
      const select = button('', 'queue-item-main', () => selectPacket(draft.packetId, {reveal: true, inspect: window.innerWidth <= 900}));
      select.setAttribute('aria-label', `Inspect held packet ${draft.packetId}, ${draft.label}${draft.edited ? ', edited local draft' : ''}`);
      const text = node('span', 'queue-item-text');
      text.append(node('span', 'queue-item-label', draft.label));
      const meta = node('span', 'queue-item-meta');
      meta.append(node('span', '', `${draft.payloadHex.length / 2} B`));
      if (state.invalid.has(draft.packetId)) meta.append(node('span', 'edited-badge', 'INVALID INPUT'));
      else if (state.drafts.has(draft.packetId) && state.drafts.get(draft.packetId).payloadHex !== draft.payloadHex) meta.append(node('span', 'edited-badge', 'UNSAVED CHANGES'));
      else if (draft.edited) meta.append(node('span', 'edited-badge', 'EDITED'));
      else meta.append(node('span', '', 'original'));
      text.append(meta);
      select.append(node('span', 'queue-item-id', `#${draft.packetId}`), text);
      const remove = button('', 'icon-button', () => removeHeld(draft.packetId));
      remove.append(icon('close', true));
      remove.setAttribute('aria-label', `Remove held packet ${draft.packetId}`);
      remove.title = `Remove #${draft.packetId} from local queue`;
      item.append(select, remove);
      fragment.append(item);
    });
  }
  const oldScroll = $('queue-list').scrollLeft;
  $('queue-list').replaceChildren(fragment);
  $('queue-list').scrollLeft = oldScroll;
  $('event-count').textContent = state.events.length;
  $('event-count').hidden = !state.events.length;
  if (currentDraft()) $('queue-save').disabled = state.invalid.has(state.selectedId) || state.bulkBusy;
}
function clearQueue() {
  state.queue = queueAction(state.queue, {type: 'clear'});
  state.holdMatching = false;
  state.holdToken++;
  state.bulkBusy = false;
  if (state.heldOnly) refreshFilters(false);
  renderQueue();
  renderRows();
  if (currentDraft()) renderInspector(false);
  toast('Held queue cleared. Your local editor drafts remain in this browser tab.');
}
function playPreview() {
  if (state.bulkBusy) { toast('Wait for matching packets to finish loading.'); return; }
  if (queuedDirty()) { toast('Save unsaved held-draft edits or reset invalid input before previewing.', true); return; }
  try {
    const event = previewQueue(state.queue, new Date().toISOString());
    state.events.unshift(event);
    if (state.events.length > 100) state.events.pop();
    const result = $('preview-result');
    result.textContent = `Last: ${event.packetCount} validated · ${count(event.bytes)} B · nothing sent`;
    result.classList.add('ran');
    result.title = `Preview at ${utcClock(event.timeUtc)} UTC. ${event.packetCount} saved drafts parsed; sequence and checksum backends pending; live send disconnected.`;
    renderQueue();
    toast(`PREVIEW · ${event.packetCount} saved packet${event.packetCount === 1 ? '' : 's'} validated locally. Nothing sent. Sequence and checksum maintenance remain pending.`);
  } catch (error) { toast(error.message, true); }
}

function openDialog(title, eyebrow, content) {
  $('dialog-title').textContent = title;
  $('dialog-eyebrow').textContent = eyebrow;
  $('dialog-body').replaceChildren(...(Array.isArray(content) ? content : [content]));
  if (!$('studio-dialog').open) $('studio-dialog').showModal();
}
function openCapabilities() {
  const content = [node('p', '', 'The live source tails the parent capture through a bounded snapshot and EventSource stream. Recorded history is a separate explicit source. Local drafts and Play never send traffic. Only Forward held acts on a current genuinely held request through the privileged bridge.')];
  const capabilities = [['Live capture source', state.mode === 'live' ? `${state.captureState} · ${state.streamState}` : 'Viewing explicit history', state.liveConnected], ['Bridge readiness', state.bridge?.ready ? state.bridge.mode : state.bridge?.reason || 'Unavailable', Boolean(state.bridge?.ready)], ['Current held forwarding', state.bridge?.canForward ? 'Bridge capability advertised' : state.bridge?.reason || 'Not connected', Boolean(state.bridge?.canForward)], ['Typed live editing', state.bridge?.canEdit ? 'Proven codec fields only' : 'Unavailable / schema unproven', Boolean(state.bridge?.canEdit)], ['Local draft / Play', 'Browser-only validation; never sends', true], ['Arbitrary raw send / replay', 'No endpoint', false]];
  for (const [name, status, preview] of capabilities) {
    const row = node('div', `capability-row${preview ? ' preview' : ''}`);
    row.append(node('span', '', name), node('span', '', status));
    content.push(row);
  }
  content.push(node('div', 'dialog-notice', '“Valid framing” means only that hex and ENet boundaries can be parsed. It does not mean an edited packet is valid for a session. Recorded checksum bytes stay unverified. The observed app-counter location is not a complete application schema.'));
  openDialog('Capture & bridge capabilities', 'REPORTED RUNTIME STATE', content);
}
function openSession() {
  if (!state.session) { openCapabilities(); return; }
  const session = state.session;
  openDialog(state.mode === 'live' ? 'Current live session' : 'Recorded history', 'CAPTURE PROVENANCE', [kvList([['Session ID', session.id], ['Buffered packets', count(state.packets.length)], ['Total seen', count(state.totalSeen)], ['Capture state', state.captureState], ['Source', session.source], ['Capture path', session.capturePath || 'Imported directly into this browser tab.']]), node('div', 'dialog-notice', 'Counts describe this source only. Unknown arguments and money stay unknown. A bridge receipt confirms its operation, not a successful in-game economic effect; ENet ACKs are transport-only.')]);
}
function openShortcuts() {
  const shortcuts = node('div', 'shortcut-list');
  for (const [label, keys] of [['Focus packet search', ['/']], ['Previous / next packet', ['K / J', '↑ / ↓']], ['First / last filtered packet', ['Home', 'End']], ['Hold / unhold selected packet', ['H']], ['Focus local draft editor', ['E']], ['Preview saved held queue', ['Ctrl', 'Enter']], ['Open keyboard shortcuts', ['?']], ['Close dialog', ['Esc']]]) {
    const keyElements = node('span');
    for (const key of keys) keyElements.append(node('kbd', '', key));
    shortcuts.append(node('span', '', label), keyElements);
  }
  openDialog('Make yourself at home.', 'KEYBOARD FIRST', [shortcuts, node('div', 'dialog-notice', 'Navigation shortcuts do not run while you are typing in a field. In the table, Enter opens the inspector on narrow screens. Hold matching copies the current filtered recording into the local queue (up to 100 packets); changing the filters updates this rule. Turning it off keeps existing held drafts. Play never sends traffic.')]);
}
function settingsSelect(label, description, options, value, change) {
  const row = node('label', 'settings-row');
  const text = node('div');
  text.append(node('strong', '', label), node('small', '', description));
  const select = node('select');
  select.setAttribute('aria-label', label);
  for (const [key, title] of options) {
    const option = node('option', '', title);
    option.value = key;
    select.append(option);
  }
  select.value = value;
  select.addEventListener('change', () => { change(select.value); applyPreferences(); });
  row.append(text, select);
  return row;
}
function openSettings() {
  openDialog('A workspace, your way.', 'APPEARANCE & PRIVACY', [settingsSelect('Theme', 'Two quiet palettes. One pale mint accent.', [['ink', 'Ink'], ['slate', 'Slate']], state.preferences.theme, value => { state.preferences.theme = value; }), settingsSelect('Row density', 'A little more room, or a few more packets.', [['comfortable', 'Comfortable · 35px'], ['compact', 'Compact · 33px']], state.preferences.density, value => { state.preferences.density = value; }), settingsSelect('Session sidebar', 'Automatic below 1,370px. Inspector replaces the list on narrow screens.', [['auto', 'Automatic'], ['open', 'Show on desktop'], ['closed', 'Hidden']], state.preferences.sidebar, value => { state.preferences.sidebar = value; }), node('h3', '', 'What stays in this browser'), node('p', '', 'Only appearance and filter preferences are stored locally. Imported files, payloads, local drafts, held packets and preview history stay in tab memory and disappear when you reload.'), node('div', 'dialog-notice', 'Times are displayed in UTC. All editing is local. Checksum verification, automatic counter upkeep, live interception and forwarding are intentionally disconnected.')]);
}
function openHistory() {
  const content = [];
  if (!state.events.length) {
    content.push(node('p', '', 'No local previews yet. Hold a recorded packet, optionally edit and save its draft, then choose Play PREVIEW. The log records local validation only.'));
  } else {
    content.push(node('p', '', 'Local validation events only. No packet was sent. Up to the latest 100 events are kept in this tab.'));
    for (const event of state.events) {
      const entry = node('article', 'log-entry');
      const header = node('div', 'log-entry-header');
      header.append(node('span', 'small-badge', 'PREVIEW'), document.createTextNode(`${event.packetCount} packet${event.packetCount === 1 ? '' : 's'}`), node('code', '', `${utcClock(event.timeUtc)} UTC`));
      entry.append(header, node('p', '', `${count(event.bytes)} bytes parsed · ${event.editedCount} edited drafts · nothing sent. Sequence and checksum backends pending; live send disconnected.`), node('div', 'log-packets', event.packets.map(packet => `#${packet.packetId}${packet.edited ? ` (${packet.changedBytes} changed bytes)` : ''}`).join('  ·  ')));
      content.push(entry);
    }
  }
  openDialog('Preview log', 'LOCAL EVENTS · NOT A SEND LOG', content);
}
async function copyHex() {
  const draft = currentDraft();
  if (!draft) return;
  try {
    await navigator.clipboard.writeText(draft.payloadHex);
    toast(`Copied ${draft.payloadHex.length / 2} bytes of ${draft.edited ? 'local draft' : 'recorded'} payload hex.`);
  } catch {
    const area = node('textarea');
    area.value = draft.payloadHex;
    area.readOnly = true;
    area.className = 'clipboard-fallback';
    area.setAttribute('aria-label', 'Payload hex to copy manually');
    openDialog('Copy payload hex', 'LOCAL CLIPBOARD', [node('p', '', 'Clipboard access was blocked. Select and copy this complete payload manually.'), area]);
    area.focus();
    area.select();
  }
}
function readLocalFile(file) {
  if (!file) return;
  if (file.size > 32 * 1024 * 1024) { toast('Choose a JSONL recording smaller than 32 MiB. Files are read locally, not uploaded.', true); return; }
  const reader = new FileReader();
  $('import-button').disabled = true;
  $('import-button').setAttribute('aria-busy', 'true');
  reader.onerror = () => { toast('The selected local file could not be read.', true); $('import-button').disabled = false; $('import-button').removeAttribute('aria-busy'); };
  reader.onload = () => {
    try {
      const data = importCapture(reader.result);
      data.session.title = file.name;
      data.session.capturePath = '';
      state.filters = {query: '', preset: 'all', message: 'all', direction: 'all'};
      state.sourceToken++;
      installRecording(data, 'local');
      toast(`${count(data.packets.length)} recorded packets imported into browser memory. No upload occurred. Previous local drafts were cleared.`);
    } catch (error) { toast(`Import not applied: ${error.message}`, true); }
    finally { $('import-button').disabled = false; $('import-button').removeAttribute('aria-busy'); }
  };
  reader.readAsText(file);
}
function moveSelection(delta, edge = null) {
  if (!state.filtered.length) return;
  const current = state.filtered.findIndex(packet => packet.id === state.selectedId);
  const index = edge === 'first' ? 0 : edge === 'last' ? state.filtered.length - 1 : Math.max(0, Math.min(state.filtered.length - 1, (current < 0 ? 0 : current) + delta));
  selectPacket(state.filtered[index].id, {reveal: true});
}

$('source-select').addEventListener('change', event => loadRecording(event.target.value));
$('bridge-arm').addEventListener('click', () => bridgeCommand({op: 'arm', commands: [$('bridge-command').value]}));
$('bridge-disarm').addEventListener('click', () => bridgeCommand({op: 'disarm'}));
$('search-input').addEventListener('input', event => { state.filters.query = event.target.value; refreshFilters(true); });
for (const [id, key] of [['preset-select', 'preset'], ['message-select', 'message'], ['direction-select', 'direction']]) {
  $(id).addEventListener('change', event => { state.filters[key] = event.target.value; refreshFilters(true); });
}
$('category-list').addEventListener('click', event => {
  const category = event.target.closest('[data-preset]');
  if (!category) return;
  state.filters.preset = category.dataset.preset;
  state.filters.message = 'all';
  state.heldOnly = false;
  refreshFilters(true);
});
$('clear-filters').addEventListener('click', clearFilters);
$('packet-rows').addEventListener('click', event => {
  const row = event.target.closest('[data-packet-id]');
  if (!row) return;
  selectPacket(Number(row.dataset.packetId));
  $('packet-table').focus({preventScroll: true});
});
$('packet-rows').addEventListener('dblclick', event => {
  const row = event.target.closest('[data-packet-id]');
  if (row) selectPacket(Number(row.dataset.packetId), {inspect: true});
});
$('packet-scroll').addEventListener('scroll', () => {
  if (state.virtualFrame) return;
  state.virtualFrame = requestAnimationFrame(() => { state.virtualFrame = null; renderRows(); });
}, {passive: true});
new ResizeObserver(() => renderRows()).observe($('packet-scroll'));
$('inspector-tabs').addEventListener('click', event => { const tab = event.target.closest('[data-tab]'); if (tab) setTab(tab.dataset.tab); });
$('inspector-tabs').addEventListener('keydown', event => {
  if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
  event.preventDefault();
  const tabs = ['parsed', 'hex', 'diff'];
  const index = tabs.indexOf(state.tab);
  const next = event.key === 'Home' ? 0 : event.key === 'End' ? 2 : (index + (event.key === 'ArrowRight' ? 1 : 2)) % 3;
  setTab(tabs[next], true);
});
$('edit-target').addEventListener('change', event => switchEditTarget(event.target.value));
$('command-select').addEventListener('change', event => switchEditTarget(state.target, Number(event.target.value)));
$('payload-editor').addEventListener('input', onEditorInput);
$('edit-focus').addEventListener('click', focusEditor);
$('reset-original').addEventListener('click', resetOriginal);
$('queue-save').addEventListener('click', () => saveSelected());
$('hold-selected').addEventListener('click', toggleSelectedHold);
$('queue-play').addEventListener('click', playPreview);
$('queue-clear').addEventListener('click', clearQueue);
$('preview-history').addEventListener('click', openHistory);
$('hold-matching').addEventListener('click', () => {
  state.holdMatching = !state.holdMatching;
  if (state.holdMatching) holdFiltered();
  else { state.holdToken++; state.bulkBusy = false; renderQueue(); toast('Matching hold rule disabled. Existing held drafts were kept.'); }
});
$('copy-hex').addEventListener('click', copyHex);
$('preview-info').addEventListener('click', openCapabilities);
$('capabilities-button').addEventListener('click', openCapabilities);
$('nav-session').addEventListener('click', openSession);
$('session-card').addEventListener('click', openSession);
for (const id of ['nav-help', 'shortcuts-button', 'status-help']) $(id).addEventListener('click', openShortcuts);
$('nav-settings').addEventListener('click', openSettings);
$('nav-workbench').addEventListener('click', () => { state.heldOnly = false; document.querySelector('.main').classList.remove('inspecting'); refreshFilters(true); revealSelection(); $('packet-table').focus(); });
$('nav-held').addEventListener('click', () => { state.heldOnly = !state.heldOnly; document.querySelector('.main').classList.remove('inspecting'); refreshFilters(true); $('packet-table').focus(); });
$('mobile-inspector-button').addEventListener('click', () => { if (!summaryPacket()) { toast('Select a recorded packet first.'); return; } document.querySelector('.main').classList.add('inspecting'); });
$('back-to-packets').addEventListener('click', () => { document.querySelector('.main').classList.remove('inspecting'); revealSelection(); $('packet-table').focus(); });
$('theme-toggle').addEventListener('click', () => { state.preferences.theme = state.preferences.theme === 'ink' ? 'slate' : 'ink'; applyPreferences(); });
$('density-toggle').addEventListener('click', () => { state.preferences.density = state.preferences.density === 'compact' ? 'comfortable' : 'compact'; applyPreferences(); });
$('sidebar-toggle').addEventListener('click', () => {
  const visible = state.preferences.sidebar === 'open' || (state.preferences.sidebar === 'auto' && window.innerWidth > 1370);
  state.preferences.sidebar = visible ? 'closed' : 'open';
  applyPreferences();
});
$('import-button').addEventListener('click', () => { $('file-input').value = ''; $('file-input').click(); });
$('file-input').addEventListener('change', event => readLocalFile(event.target.files[0]));
$('dialog-close').addEventListener('click', () => $('studio-dialog').close());
$('dialog-done').addEventListener('click', () => $('studio-dialog').close());
$('studio-dialog').addEventListener('click', event => { if (event.target === $('studio-dialog')) { const rect = $('studio-dialog').getBoundingClientRect(); if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom) $('studio-dialog').close(); } });
document.addEventListener('keydown', event => {
  if ($('studio-dialog').open) {
    if (event.key === 'Escape') { event.preventDefault(); $('studio-dialog').close(); }
    return;
  }
  if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') { event.preventDefault(); playPreview(); return; }
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  const typing = event.target instanceof HTMLElement && (event.target.matches('input,textarea,select') || event.target.isContentEditable);
  if (typing) {
    if (event.key === 'Escape') { event.target.blur(); $('packet-table').focus(); }
    return;
  }
  if (event.target.closest?.('[role="tablist"]') && event.key.startsWith('Arrow')) return;
  if (event.key === '/') { event.preventDefault(); $('search-input').focus(); $('search-input').select(); }
  else if (event.key === '?') { event.preventDefault(); openShortcuts(); }
  else if (event.key.toLowerCase() === 'j' || event.key === 'ArrowDown') { event.preventDefault(); moveSelection(1); }
  else if (event.key.toLowerCase() === 'k' || event.key === 'ArrowUp') { event.preventDefault(); moveSelection(-1); }
  else if (event.key === 'Home' || event.key === 'End') { event.preventDefault(); moveSelection(0, event.key === 'Home' ? 'first' : 'last'); }
  else if (event.key.toLowerCase() === 'h') { event.preventDefault(); toggleSelectedHold(); }
  else if (event.key.toLowerCase() === 'e') { event.preventDefault(); focusEditor(); }
  else if (event.key === 'Enter' && event.target === $('packet-table')) { event.preventDefault(); document.querySelector('.main').classList.add('inspecting'); }
});
window.addEventListener('resize', () => { renderRows(); $('sidebar-toggle').setAttribute('aria-expanded', String(state.preferences.sidebar === 'open' || (state.preferences.sidebar === 'auto' && window.innerWidth > 1370))); });

// Read-only observability for browser QA; no hidden state-changing test hooks.
window.PacketStudio = Object.freeze({snapshot: () => Object.freeze({mode: state.mode, liveConnected: state.liveConnected, captureState: state.captureState, streamState: state.streamState, sessionId: state.session?.id, totalSeen: state.totalSeen, bridgeReady: Boolean(state.bridge?.ready), canForward: Boolean(state.mode === 'live' && state.bridge?.canForward), canEdit: Boolean(state.mode === 'live' && state.bridge?.canEdit), bridgeHeldCount: state.bridge?.pending?.length || 0, source: state.source, packetCount: state.packets.length, filteredCount: state.filtered.length, renderedRows: $('packet-rows').childElementCount, selectedId: state.selectedId, queueIds: state.queue.map(draft => draft.packetId), queueCount: state.queue.length, previewCount: state.events.length, lastPreview: state.events[0] ? structuredClone(state.events[0]) : null, invalidPacketIds: [...state.invalid.keys()], edited: Boolean(currentDraft()?.edited), theme: state.preferences.theme, density: state.preferences.density})});
applyPreferences();
syncFilterControls();
loadRecording();
setInterval(() => { if (state.mode === 'live') refreshBridge(); }, 2000);
window.addEventListener('pagehide', () => state.stream?.close());
