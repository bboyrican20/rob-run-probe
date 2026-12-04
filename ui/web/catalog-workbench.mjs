// Catalog metadata, browser-saved typed proposals, and the explicit catalog-wide live arm.
import {classifyFieldInput, stringifyTypedJSON, displayFieldValue, fieldInputKind} from './typed-fields.mjs';

export function filterCatalogEntries(entries, query = '', state = 'all') {
  const terms = String(query).trim().toLowerCase().split(/\s+/).filter(Boolean);
  return entries.filter(entry => {
    if (state !== 'all' && entry.state !== state) return false;
    const haystack = [entry.class, entry.namespace, entry.supplied_name, entry.native_name,
      entry.class_id, entry.tdi, entry.state, entry.abstract ? 'abstract' : 'concrete',
      entry.reason, ...(entry.requires_context || []),
      ...(entry.fields || []).flatMap(field => [field.name, field.legacy_alias, field.type])]
      .filter(value => value != null).join(' ').toLowerCase();
    return terms.every(term => haystack.includes(term));
  });
}

export function defaultCatalogEntry(entries) {
  return entries.find(entry => !entry.abstract && entry.state === 'complete' && entry.fields?.some(field => field.editable))
    || entries.find(entry => !entry.abstract && entry.state === 'complete')
    || entries.find(entry => !entry.abstract && entry.fields?.some(field => field.editable))
    || entries[0] || null;
}

const decimalPattern = /^-?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i;
const hasNonzeroMantissa = text => /[1-9]/.test(text.split(/[eE]/)[0]);
const logicalType = value => value === null ? 'null'
  : value && typeof value === 'object' && typeof value.$int === 'string' ? 'exact integer'
  : Array.isArray(value) ? 'array' : typeof value;

function parseExactLocalJSON(text) {
  const value = JSON.parse(text);
  // Examine numeric tokens, never digits inside quoted strings, before accepting
  // JSON.parse's floating-point values. This is local JSON validation only.
  for (const match of text.matchAll(/"(?:\\[\s\S]|[^"\\])*"|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/g)) {
    const token = match[0];
    if (token.startsWith('"')) continue;
    const number = Number(token);
    if (!Number.isFinite(number) || (number === 0 && hasNonzeroMantissa(token))) throw new Error('JSON number overflows or underflows. Quote it to retain the text.');
    if (/^-?\d+$/.test(token) && !Number.isSafeInteger(number)) throw new Error('Wide JSON integers require an exact {"$int":"decimal"} tag.');
  }
  return value;
}

export function classifyLocalInput(raw, field = {}) {
  raw = String(raw ?? '');
  const text = raw.trim();
  const result = (status, message, value, type = logicalType(value), extra = {}) => ({raw, status, message, value, type, ...extra});
  if (field.editable !== true || !fieldInputKind(field)) {
    return result('unknown', field.reason || 'Layout or typed input is unresolved; read-only metadata.', undefined, 'undefined', {preserve:false, intended:null, wireType:null});
  }
  if (!text) return result('preserve', 'Unresolved / omitted — blank preserves this field; no value is invented.', undefined, 'undefined', {preserve:true, intended:null, wireType:null});
  if (raw.length > 131014) return result('invalid', 'Input is too large for this local editor.', undefined, 'undefined', {preserve:false, intended:null, wireType:null});
  if (text === 'null') return result(field.nullable ? 'compatible' : 'incompatible',
    field.nullable ? 'Compatible · explicit null is a local proposal only; for a live edit use a real value, or leave the field blank to preserve the actual arrival.' : 'Incompatible · explicit null for a non-nullable field; local proposal only.', null, 'null', {preserve:false, intended:null, wireType:null});
  try {
    if (text.startsWith('"') && typeof JSON.parse(text) !== 'string') throw new Error('Enter a complete quoted JSON string.');
    const inputKind = fieldInputKind(field);
    if (inputKind !== 'string' && decimalPattern.test(text) && !/^-?\d+$/.test(text)) {
      const number = Number(text);
      if (!Number.isFinite(number)) throw new Error('Numeric input is not finite. Quote it to keep it as text.');
      if (number === 0 && hasNonzeroMantissa(text)) throw new Error('Nonzero numeric input underflows to zero. Quote it to keep the exact text.');
    }
    const structured = inputKind !== 'string' && /^[\[{]/.test(text) ? parseExactLocalJSON(text) : undefined;
    const classified = classifyFieldInput(raw, field);
    let value = classified.value;
    if (structured !== undefined) value = structured;
    if (inputKind !== 'string' && /^-?\d+$/.test(text) && !Number.isSafeInteger(Number(text))) {
      value = {$int:BigInt(text).toString()};
      if (!['integer','reference'].includes(inputKind)) classified.intended = false;
    }
    if (inputKind==='string' && typeof value==='string' && Number.isInteger(field.max_chars) && value.length>field.max_chars) classified.intended=false;
    const status = classified.intended ? 'compatible' : 'incompatible';
    const rounding = typeof value === 'number' && decimalPattern.test(text) && Number(text) !== value
      ? ` · rounding shown explicitly: ${text} → ${displayFieldValue(value)}` : '';
    const typed = classified.intended ? '' : ` · experimental wire type: ${classified.wireType || 'unresolved'}`;
    return result(status, `${classified.intended ? 'Compatible with supplied metadata' : 'Incompatible with supplied type / bounds; experimental typed proposal'} · ${logicalType(value)}${rounding}${typed}`, value, logicalType(value), {preserve:false, intended:classified.intended === true, wireType:classified.wireType || null});
  } catch (error) {
    return result('invalid', `Invalid input · ${error.message}`, undefined, 'undefined', {preserve:false, intended:null, wireType:null});
  }
}

export function evaluateLocalDraft(entry, raw = {}, source = '') {
  const fields = (entry.fields || []).map(field => ({field, ...classifyLocalInput(Object.hasOwn(raw, field.name) ? raw[field.name] : '', field)}));
  const invalid = fields.filter(field => field.status === 'invalid').length;
  const incompatible = fields.filter(field => field.status === 'incompatible').length;
  const fieldTypes = Object.fromEntries(fields
    .filter(field => ['compatible','incompatible'].includes(field.status)
      && field.intended === false && field.wireType)
    .map(field => [field.field.name, field.wireType]));
  const proposal = {
    schema_version: 1, mode: 'local-typed-proposal', source_sha256: source,
    class_id: entry.class_id, class: entry.class, tdi: entry.tdi,
    fields: Object.fromEntries(fields.filter(field => ['compatible','incompatible'].includes(field.status)).map(field => [field.field.name, field.value])),
    incompatible_fields: fields.filter(field => field.status === 'incompatible').map(field => field.field.name),
    preserved_fields: fields.filter(field => field.status === 'preserve').map(field => field.field.name),
    unresolved_fields: fields.filter(field => field.status === 'unknown').map(field => field.field.name),
    ...(Object.keys(fieldTypes).length ? {field_types: fieldTypes} : {}),
  };
  let preview = '', error = '';
  try { if (!invalid) preview = stringifyTypedJSON(proposal); }
  catch (problem) { error = problem.message; }
  const editable = fields.some(field => field.status !== 'unknown') || (!fields.length && entry.state === 'complete');
  return {fields, invalid, incompatible, proposal, preview, error,
    canApply: !entry.abstract && editable && !invalid && !error};
}

export function localDraftStorageKey(source, classId) {
  return `packet-studio:catalog-local:v1:${source}:${String(classId)}`;
}

export function catalogRuleStoragePrefix(source) {
  return `packet-studio:catalog-local:v1:${String(source)}:`;
}

function stableValue(value) {
  if (Array.isArray(value)) return value.map(stableValue);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, stableValue(value[key])]));
  }
  return value;
}

function stableJSON(value) {
  return JSON.stringify(stableValue(value));
}

export function collectAppliedCatalogRules(storage, catalog) {
  // Only saved ("applied") snapshots are candidates. Pending raw text stays local.
  const blank = {rules: [], skipped: [], conflicts: [], savedClasses: 0};
  if (!catalog || !Array.isArray(catalog.entries)) return blank;
  const source = catalog.source_sha256;
  const prefix = catalogRuleStoragePrefix(source);
  const byClass = new Map(catalog.entries.map(entry => [String(entry.class_id), entry]));
  let keys = [];
  try {
    for (let index = 0; index < Number(storage?.length || 0); index++) {
      const key = storage.key(index);
      if (typeof key === 'string' && key.startsWith(prefix)) keys.push(key);
    }
  } catch (error) {
    return {...blank, skipped: [{class_id: null, reason: `Browser storage unavailable: ${error.message}`}]};
  }
  const candidates = [];
  const skipped = [];
  let savedClasses = 0;
  for (const key of keys.sort()) {
    const storedId = key.slice(prefix.length);
    const entry = byClass.get(storedId);
    if (!entry) {
      skipped.push({class_id: storedId, reason: 'Stored draft does not match any catalog class.'});
      continue;
    }
    const classId = entry.class_id;
    let record;
    try { record = JSON.parse(storage.getItem(key)); }
    catch (error) { skipped.push({class_id: classId, reason: `Stored draft is not valid JSON: ${error.message}`}); continue; }
    if (!record || record.schema_version !== 1 || record.source_sha256 !== source
        || String(record.class_id) !== String(classId)) {
      skipped.push({class_id: classId, reason: 'Stored draft has a different source or class.'});
      continue;
    }
    const applied = record.draft?.applied;
    if (!applied) continue;
    savedClasses++;
    if (entry.abstract === true || entry.name_verified !== true || !entry.native_name) {
      skipped.push({class_id: classId, command: null, reason: 'Entry has no proven native dispatch name.'});
      continue;
    }
    let proposal;
    try { proposal = JSON.parse(applied.typed_json); }
    catch (error) { skipped.push({class_id: classId, command: entry.native_name, reason: `Applied snapshot is not valid JSON: ${error.message}`}); continue; }
    if (!proposal || proposal.mode !== 'local-typed-proposal' || String(proposal.class_id) !== String(classId)
        || !proposal.fields || typeof proposal.fields !== 'object' || Array.isArray(proposal.fields)) {
      skipped.push({class_id: classId, command: entry.native_name, reason: 'Applied snapshot has an unexpected shape.'});
      continue;
    }
    const edits = {};
    const fieldTypes = {};
    const unsupported = [];
    const incompatible = new Set(Array.isArray(proposal.incompatible_fields) ? proposal.incompatible_fields : []);
    const rawValues = applied.raw && typeof applied.raw === 'object' && !Array.isArray(applied.raw) ? applied.raw : {};
    const proposalTypes = proposal.field_types && typeof proposal.field_types === 'object'
      && !Array.isArray(proposal.field_types) ? proposal.field_types : {};
    for (const [name, value] of Object.entries(proposal.fields)) {
      const field = (entry.fields || []).find(candidate => candidate.name === name);
      if (!field) { unsupported.push(`${name}: not in this class`); continue; }
      if (field.editable !== true) { unsupported.push(`${name}: read-only in the catalog`); continue; }
      if (value === null) { unsupported.push(`${name}: explicit null is not a live edit`); continue; }
      let wireType = typeof proposalTypes[name] === 'string' ? proposalTypes[name] : null;
      if (!wireType) {
        // Older applied snapshots do not store field_types. Reconstruct the same
        // detection the autoedit form uses from the exact raw applied text.
        const rawText = Object.hasOwn(rawValues, name) ? rawValues[name] : '';
        try {
          const classified = classifyFieldInput(String(rawText ?? ''), field);
          if (classified.intended === false && classified.wireType) wireType = classified.wireType;
        } catch {}
      }
      if (incompatible.has(name) && !wireType) {
        unsupported.push(`${name}: incompatible and no experimental wire type is available`);
        continue;
      }
      edits[name] = value;
      if (wireType) fieldTypes[name] = wireType;
    }
    if (!Object.keys(edits).length) {
      skipped.push({class_id: classId, command: entry.native_name,
        reason: unsupported.length ? `No supported field: ${unsupported.join('; ')}` : 'Applied snapshot contains no field values.'});
      continue;
    }
    candidates.push({class_id: classId, command: entry.native_name, edits,
      field_types: fieldTypes, unsupported});
  }
  const byCommand = new Map();
  const conflicts = [];
  for (const candidate of candidates) {
    const prior = byCommand.get(candidate.command);
    if (!prior) { byCommand.set(candidate.command, {...candidate, class_ids: [candidate.class_id]}); continue; }
    prior.class_ids.push(candidate.class_id);
    if (stableJSON(prior.edits) !== stableJSON(candidate.edits)
        || stableJSON(prior.field_types || {}) !== stableJSON(candidate.field_types || {})) {
      if (!prior.conflict) conflicts.push({command: candidate.command, class_ids: [...prior.class_ids]});
      prior.conflict = true;
    }
  }
  const rules = [];
  for (const value of byCommand.values()) {
    if (!value.conflict) rules.push({command: value.command, edits: value.edits,
      ...(Object.keys(value.field_types || {}).length ? {field_types: value.field_types} : {}),
      class_ids: value.class_ids, unsupported: value.unsupported});
  }
  rules.sort((left, right) => left.command.localeCompare(right.command));
  return {rules, skipped, conflicts, savedClasses};
}

export function buildCatalogArmCommand(rules) {
  if (!Array.isArray(rules) || !rules.length) throw new Error('No saved catalog edits are ready to arm.');
  return {op: 'catalog_arm', rules: rules.map(rule => ({
    command: rule.command, edits: rule.edits,
    ...(rule.field_types && Object.keys(rule.field_types).length ? {field_types: rule.field_types} : {}),
  }))};
}

export function catalogArmSummary(rules) {
  const fields = (rules || []).reduce((total, rule) => total + Object.keys(rule.edits || {}).length, 0);
  const experimental = (rules || []).reduce((total, rule) => total + Object.keys(rule.field_types || {}).length, 0);
  return {commands: (rules || []).length, fields, experimental};
}

const blankRaw = entry => Object.fromEntries((entry.fields || []).map(field => [field.name, '']));
const cloneRaw = raw => Object.fromEntries(Object.entries(raw));

export function isLocalDraftPending(draft) {
  const prior = draft.applied?.raw || {};
  const names = new Set([...Object.keys(draft.raw), ...Object.keys(prior)]);
  return [...names].some(name => (Object.hasOwn(draft.raw, name) ? draft.raw[name] : '') !== (Object.hasOwn(prior, name) ? prior[name] : ''));
}

export function applyLocalSnapshot(entry, draft, source, appliedAt = '') {
  const evaluated = evaluateLocalDraft(entry, draft.raw, source);
  if (!evaluated.canApply) throw new Error('Cannot apply invalid or unresolved local input.');
  return {raw: cloneRaw(draft.raw), applied: {raw: cloneRaw(draft.raw), typed_json: evaluated.preview, applied_at: appliedAt}};
}

function sameStoredProposal(stored, evaluated) {
  if (!stored || typeof stored !== 'object' || Array.isArray(stored)) return false;
  for (const key of ['schema_version','mode','source_sha256','class_id','class','tdi',
    'fields','incompatible_fields','preserved_fields','unresolved_fields']) {
    if ((key === 'class' || key === 'tdi') && stored[key] === undefined) continue;
    const fallback = ['incompatible_fields','preserved_fields','unresolved_fields'].includes(key) ? [] : null;
    if (stableJSON(stored[key] ?? fallback) !== stableJSON(evaluated[key] ?? fallback)) return false;
  }
  // Older snapshots predate field_types. Accept them structurally; the collector
  // reconstructs the same experimental types from the exact applied raw text.
  if (stored.field_types !== undefined
      && stableJSON(stored.field_types) !== stableJSON(evaluated.field_types || {})) return false;
  return true;
}

export function restoreLocalDraft(storage, source, entry) {
  const blank = {raw: blankRaw(entry), applied: null};
  try {
    const saved = storage.getItem(localDraftStorageKey(source, entry.class_id));
    if (saved == null) return {draft: blank, error: null, found: false};
    const record = JSON.parse(saved);
    if (record.schema_version !== 1 || record.source_sha256 !== source || String(record.class_id) !== String(entry.class_id)) throw new Error('Stored draft has a different source or class.');
    const readRaw = object => {
      if (!object || typeof object !== 'object' || Array.isArray(object)) throw new Error('Stored raw draft is malformed.');
      return Object.fromEntries((entry.fields || []).map(field => {
        const raw = Object.hasOwn(object, field.name) ? object[field.name] : '';
        if (typeof raw !== 'string' || raw.length > 131014) throw new Error('Stored raw field is malformed or too large.');
        return [field.name, raw];
      }));
    };
    const draft = {raw:readRaw(record.draft?.raw), applied:null};
    if (record.draft.applied != null) {
      const applied = record.draft.applied;
      const appliedRaw = readRaw(applied.raw);
      const evaluated = evaluateLocalDraft(entry, appliedRaw, source);
      if (!evaluated.canApply || typeof applied.typed_json !== 'string'
          || !sameStoredProposal(JSON.parse(applied.typed_json), evaluated.proposal)
          || typeof applied.applied_at !== 'string') throw new Error('Stored snapshot does not match its typed values.');
      draft.applied = {raw:appliedRaw, typed_json:applied.typed_json, applied_at:applied.applied_at};
    }
    return {draft, error:null, found:true};
  } catch (error) {
    return {draft:blank, error:`Could not restore stored draft: ${error.message}`, found:false};
  }
}

export function persistLocalDraft(storage, source, entry, draft) {
  try {
    const key = localDraftStorageKey(source, entry.class_id);
    const text = stringifyTypedJSON({schema_version:1, source_sha256:source, class_id:entry.class_id, draft});
    storage.setItem(key, text);
    if (storage.getItem(key) !== text) throw new Error('Storage readback did not match; persistence is unconfirmed.');
    return {ok:true, error:null};
  } catch (error) {
    return {ok:false, error:`Not saved in browser storage: ${error.message}`};
  }
}

export function catalogSummary(entries) {
  const states = {};
  for (const entry of entries) Object.defineProperty(states, entry.state, {value:(Object.hasOwn(states, entry.state) ? states[entry.state] : 0) + 1, enumerable:true, writable:true, configurable:true});
  return {entries:entries.length, fields:entries.reduce((sum, entry) => sum + entry.fields.length, 0),
    concrete:entries.filter(entry => !entry.abstract).length, abstract:entries.filter(entry => entry.abstract).length, states};
}

export function validateLocalCatalog(catalog) {
  if (catalog?.schema_version !== 1 || catalog?.mode !== 'local-catalog' || !Array.isArray(catalog.entries)) throw new Error('Expected a version 1 local-catalog metadata file.');
  if (typeof catalog.source_sha256 !== 'string' || !/^[a-f\d]{64}$/i.test(catalog.source_sha256)) throw new Error('Catalog source fingerprint is missing or invalid.');
  const ids = new Set();
  for (const entry of catalog.entries) {
    if (entry.class_id == null || !['number','string'].includes(typeof entry.class_id) || !String(entry.class_id).length || !Array.isArray(entry.fields) || typeof entry.state !== 'string') throw new Error('Catalog contains incomplete class metadata.');
    const id = String(entry.class_id);
    if (ids.has(id)) throw new Error(`Duplicate catalog class ID: ${id}`);
    ids.add(id);
    if (entry.fields.some(field => !field || typeof field.name !== 'string' || !field.name)) throw new Error(`Class ${id} has an unnamed source field.`);
  }
  return catalog;
}

function prettyTypedJSON(value, depth = 0) {
  if (!value || typeof value !== 'object') return stringifyTypedJSON(value);
  const isArray = Array.isArray(value), keys = Object.keys(value);
  if (!keys.length) return isArray ? '[]' : '{}';
  const indent = '  '.repeat(depth + 1), endIndent = '  '.repeat(depth);
  return (isArray ? '[\n' : '{\n') + keys.map(key => indent + (isArray ? '' : `${JSON.stringify(key)}: `) + prettyTypedJSON(value[key], depth + 1)).join(',\n') + `\n${endIndent}` + (isArray ? ']' : '}');
}

function fieldConstraintText(field) {
  const parts = [field.declared_type || field.type || field.kind || 'Unknown type'];
  const minimum = field.minimum_decimal ?? field.minimum, maximum = field.maximum_decimal ?? field.maximum;
  if (minimum != null || maximum != null) parts.push(`${minimum ?? '…'} … ${maximum ?? '…'}`);
  if (field.max_chars != null) parts.push(`≤ ${field.max_chars} UTF-16 units`);
  if (field.max_bytes != null) parts.push(`≤ ${field.max_bytes} UTF-8 bytes`);
  if (field.maximum_length != null) parts.push(`length ≤ ${field.maximum_length}`);
  if (field.nullable) parts.push('nullable');
  return parts.join(' · ');
}

const installedDocuments = new WeakMap();

export function installCatalogWorkbench(doc = globalThis.document) {
  if (!doc) return null;
  if (installedDocuments.has(doc)) return installedDocuments.get(doc);
  const trigger = doc.getElementById('catalog-open');
  if (!trigger) return null;
  const make = (tag, className = '', text = '', attributes = {}) => {
    const node = doc.createElement(tag);
    if (className) node.className = className;
    if (text) node.textContent = String(text);
    for (const [key,value] of Object.entries(attributes)) node.setAttribute(key, String(value));
    return node;
  };
  const button = (text, action, className = '') => {
    const node = make('button', `cw-button ${className}`, text, {type:'button'});
    node.addEventListener('click', action);
    return node;
  };
  const labeled = (title, control, className = '') => {
    const label = make('label', `cw-control ${className}`);
    label.append(make('span', 'cw-label', title), control);
    return label;
  };
  const option = (value, text) => make('option', '', text, {value});
  let catalog = null, selected = null, filtered = [], pendingLoad = null, returnFocus = null;
  const drafts = new Map(), fieldNodes = new Map(), rowNodes = new Map();
  const live = {status: null, error: null, busy: false, queued: null, timer: null, syncTimer: null};
  let storage;
  try { storage = doc.defaultView.localStorage; }
  catch (error) { storage = {getItem(){throw error;}, setItem(){throw error;}}; }
  const view = (doc.defaultView && typeof doc.defaultView.setTimeout === 'function') ? doc.defaultView : globalThis;
  const dialog = make('dialog', 'cw-dialog', '', {id:'catalog-workbench', 'aria-labelledby':'catalog-title', 'aria-describedby':'catalog-safety'});
  const heading = make('header', 'cw-header');
  const titles = make('div');
  titles.append(make('div', 'cw-eyebrow', 'LOCAL CATALOG / INSPECT'), make('h2', '', 'Catalog inspector', {id:'catalog-title'}));
  const closeButton = button('Close  Esc', () => close(), 'cw-close');
  closeButton.setAttribute('aria-label', 'Close catalog inspector');
  heading.append(titles, closeButton);
  const safety = make('p', 'cw-safety', 'Saved edits stay in this browser until you explicitly arm them on the live bridge. Nothing is sent by inspection or Apply alone.', {id:'catalog-safety'});
  const livePanel = make('section', 'cw-live', '', {id:'catalog-live', 'aria-label':'Catalog live bridge'});
  const liveText = make('p', 'cw-live-text', 'Checking the live bridge…', {role:'status', 'aria-live':'polite'});
  const liveError = make('p', 'cw-live-error', '', {role:'status', 'aria-live':'polite'});
  liveError.hidden = true;
  const liveButtons = make('div', 'cw-live-buttons');
  const liveRefreshButton = button('Refresh bridge', () => { void refreshLive(); }, 'cw-live-refresh');
  const armLiveButton = button('Arm saved edits', () => { void armSaved(); }, 'cw-live-arm');
  const disarmLiveButton = button('Disarm live arm', () => { void disarmLive(); }, 'cw-live-disarm');
  liveRefreshButton.id = 'catalog-live-refresh';
  armLiveButton.id = 'catalog-live-arm';
  disarmLiveButton.id = 'catalog-live-disarm';
  liveText.id = 'catalog-live-text';
  liveButtons.append(liveRefreshButton, armLiveButton, disarmLiveButton);
  livePanel.append(liveText, liveError, liveButtons);
  const loading = make('div', 'cw-loading', '', {role:'status'});
  const loadMessage = make('p', '', 'Opening local catalog metadata…');
  const retryButton = button('Retry metadata load', () => loadCatalog());
  retryButton.hidden = true;
  loading.append(loadMessage, retryButton);
  const body = make('div', 'cw-body');
  body.hidden = true;
  const sidebar = make('aside', 'cw-sidebar', '', {'aria-label':'Catalog classes'});
  const filters = make('div', 'cw-filters');
  const search = make('input', 'cw-input', '', {id:'catalog-search', type:'search', placeholder:'Name, class ID, TDI, state…', autocomplete:'off', spellcheck:'false'});
  const stateFilter = make('select', 'cw-input', '', {id:'catalog-state-filter'});
  stateFilter.append(option('all', 'All metadata states'));
  filters.append(labeled('Search all classes', search), labeled('Metadata state', stateFilter));
  const count = make('div', 'cw-result-count', '', {id:'catalog-result-count', role:'status', 'aria-live':'polite'});
  const list = make('div', 'cw-entry-list', '', {id:'catalog-entry-list', role:'listbox', tabindex:'0', 'aria-label':'Matching catalog entries'});
  const listEmpty = make('p', 'cw-empty', 'No matching classes. Clear the search or change the state filter.');
  listEmpty.hidden = true;
  const sourceInfo = make('div', 'cw-source-info');
  sidebar.append(filters, count, list, listEmpty, sourceInfo);
  const inspector = make('section', 'cw-inspector', '', {'aria-label':'Class metadata and local drafts'});
  const inspectorHeader = make('header', 'cw-inspector-header');
  const classSelect = make('select', 'cw-input', '', {id:'catalog-class-select'});
  const identity = make('div', 'cw-identity');
  const selectionNote = make('p', 'cw-selection-note');
  inspectorHeader.append(labeled('Command / class · every source entry', classSelect), identity, selectionNote);
  const inspectorScroll = make('div', 'cw-inspector-scroll');
  const metadata = make('details', 'cw-metadata');
  const metadataSummary = make('summary', '', 'Source metadata');
  const metadataValues = make('dl', 'cw-metadata-values');
  metadata.append(metadataSummary, metadataValues);
  const entryReason = make('p', 'cw-entry-reason');
  const draftHeading = make('div', 'cw-section-heading');
  const dirtyBadge = make('span', 'cw-dirty', '', {id:'catalog-dirty-state'});
  draftHeading.append(make('h3', '', 'Current raw draft'), dirtyBadge);
  const liveNote = make('p', 'cw-live-note', '');
  const guide = make('p', 'cw-input-guide', 'Blank = preserve / unresolved. null = explicit null. "" = empty text. Quoted text stays text. Wide integers remain exact. No field values are prefilled.');
  const legend = make('div', 'cw-legend', '', {'aria-label':'Validation colors'});
  for (const [status,text] of [['compatible','Compatible'],['incompatible','Incompatible · local proposal'],['unknown','Unresolved / read-only'],['invalid','Invalid']]) legend.append(make('span', `cw-legend-${status}`, text));
  const fieldsHost = make('div', 'cw-fields', '', {id:'catalog-fields'});
  const rawDetails = make('details', 'cw-preview-details');
  const rawPreview = make('pre', 'cw-json', '', {id:'catalog-raw-preview', tabindex:'0'});
  rawDetails.append(make('summary', '', 'Current raw inputs · exact text'), rawPreview);
  const proposalHeading = make('h3', 'cw-preview-title', 'Typed JSON · local proposal');
  const proposalNote = make('p', 'cw-preview-note', 'Not a serialized packet, runtime configuration, or evidence of server acceptance. Omitted fields have no invented values.');
  const currentPreview = make('pre', 'cw-json', '', {id:'catalog-proposal-preview', tabindex:'0', 'aria-label':'Current typed JSON local proposal'});
  const appliedDetails = make('details', 'cw-applied');
  appliedDetails.open = true;
  const appliedSummary = make('summary', '', 'Last locally applied snapshot');
  const appliedTime = make('p', 'cw-preview-note');
  const appliedPreview = make('pre', 'cw-json', '', {id:'catalog-applied-preview', tabindex:'0', 'aria-label':'Last locally applied typed JSON'});
  const appliedRawDetails = make('details', 'cw-preview-details');
  const appliedRaw = make('pre', 'cw-json', '', {id:'catalog-applied-raw', tabindex:'0'});
  appliedRawDetails.append(make('summary', '', 'Applied raw inputs · exact text'), appliedRaw);
  appliedDetails.append(appliedSummary, appliedTime, appliedPreview, appliedRawDetails);
  inspectorScroll.append(metadata, entryReason, draftHeading, liveNote, guide, legend, fieldsHost, rawDetails, proposalHeading, proposalNote, currentPreview, appliedDetails);
  const actions = make('footer', 'cw-actions');
  const status = make('p', 'cw-storage-status', '', {id:'catalog-storage-status', role:'status', 'aria-live':'polite'});
  const actionButtons = make('div', 'cw-action-buttons');
  const clearButton = button('Clear raw inputs', () => replaceRaw(blankRaw(selected)));
  const restoreButton = button('Restore applied', () => {
    const record = currentRecord();
    if (record?.draft.applied) replaceRaw(cloneRaw(record.draft.applied.raw));
  });
  const applyButton = button('Apply to local draft', () => {
    const record = currentRecord();
    if (!record) return;
    try {
      const candidate = applyLocalSnapshot(selected, record.draft, catalog.source_sha256, new Date().toISOString());
      const saved = persistLocalDraft(storage, catalog.source_sha256, selected, candidate);
      record.error = saved.error;
      record.saved = saved.ok;
      if (saved.ok) record.draft = candidate;
    } catch (error) { record.error = error.message; }
    refreshDraft();
    renderLive();
    if (record.saved) maybeSyncLive();
  }, 'cw-apply');
  applyButton.id = 'catalog-apply';
  actionButtons.append(clearButton, restoreButton, applyButton);
  actions.append(status, actionButtons);
  inspector.append(inspectorHeader, inspectorScroll, actions);
  body.append(sidebar, inspector);
  dialog.append(heading, safety, livePanel, loading, body);
  doc.body.append(dialog);
  trigger.setAttribute('aria-haspopup', 'dialog');
  trigger.setAttribute('aria-controls', dialog.id);
  trigger.setAttribute('aria-expanded', 'false');

  function currentRecord() {
    if (!selected || !catalog) return null;
    const key = String(selected.class_id);
    if (!drafts.has(key)) {
      const restored = restoreLocalDraft(storage, catalog.source_sha256, selected);
      drafts.set(key, {...restored, saved:restored.found && !restored.error});
    }
    return drafts.get(key);
  }

  function savedSnapshot() {
    if (!catalog) return {rules: [], skipped: [], conflicts: [], savedClasses: 0};
    return collectAppliedCatalogRules(storage, catalog);
  }

  function activeCatalogRules() {
    return Array.isArray(live.status?.catalog_rules) ? live.status.catalog_rules : [];
  }

  function rulesSignature(rules) {
    return stableJSON((rules || []).map(rule => [rule.command, rule.edits]));
  }

  function updateLiveNote(saved = savedSnapshot()) {
    if (!selected) {
      liveNote.hidden = true;
      liveNote.textContent = '';
      return;
    }
    liveNote.hidden = false;
    const classId = String(selected.class_id);
    const conflict = saved.conflicts.find(item => item.command === selected.native_name);
    if (conflict) {
      liveNote.dataset.state = 'error';
      liveNote.textContent = `CONFLICT · different saved edits target ${conflict.command}. Resolve them before arming.`;
      return;
    }
    const rule = saved.rules.find(item => item.class_ids.includes(classId));
    if (rule) {
      const fields = Object.keys(rule.edits);
      const active = activeCatalogRules().find(item => item.command === rule.command);
      const experimental = Object.entries(rule.field_types || {});
      const extra = experimental.length
        ? ` Experimental: ${experimental.map(([name, type]) => `${name} as ${type}`).join(', ')}.` : '';
      liveNote.dataset.state = active ? 'live' : 'saved';
      liveNote.textContent = (active
        ? `SAVED + LIVE · ${rule.command} · ${fields.length} field${fields.length === 1 ? '' : 's'} armed (${fields.join(', ')}). Future matching requests are edited in place and forwarded immediately.`
        : `SAVED · ${rule.command} · ${fields.join(', ')}. Arm the catalog to apply this command live.`) + extra;
      return;
    }
    const skipped = saved.skipped.find(item => String(item.class_id) === classId);
    liveNote.dataset.state = 'local';
    liveNote.textContent = skipped ? `LOCAL ONLY · ${skipped.reason}`
      : 'No applied snapshot for this class. Pending raw input is never armed.';
  }

  function renderLive() {
    const saved = savedSnapshot();
    const summary = catalogArmSummary(saved.rules);
    const active = activeCatalogRules();
    const status = live.status;
    const ready = status?.canCatalogArm === true;
    const conflictText = saved.conflicts.length
      ? ` Conflicting saved edits: ${saved.conflicts.map(item => item.command).join(', ')}.` : '';
    const skippedText = saved.skipped.length ? ` ${saved.skipped.length} saved class${saved.skipped.length === 1 ? '' : 'es'} cannot be armed.` : '';
    const experimentalText = summary.experimental
      ? ` ${summary.experimental} experimental typed field${summary.experimental === 1 ? '' : 's'} included.` : '';
    let text;
    if (!status) {
      text = 'Live bridge unavailable. Saved edits remain local.';
    } else if (!ready) {
      text = `Bridge ${status.mode || 'unavailable'}: ${status.reason || status.catalogReason || 'not ready'}. Saved edits remain local.`;
    } else {
      const activeFields = active.reduce((total, rule) => total + (rule.fields?.length || 0), 0);
      text = `Bridge ${status.mode}. ${active.length} active catalog rule${active.length === 1 ? '' : 's'}`
        + `${active.length ? ` (${activeFields} field${activeFields === 1 ? '' : 's'})` : ''}; `
        + `${summary.commands} armable command${summary.commands === 1 ? '' : 's'} / ${summary.fields} field${summary.fields === 1 ? '' : 's'}; ${saved.savedClasses} saved class${saved.savedClasses === 1 ? '' : 'es'} total.${conflictText}${skippedText}${experimentalText}`;
      if (live.queued) text = `Arm request ${String(live.queued).slice(0, 8)}… queued; awaiting the privileged bridge receipt. ${text}`;
    }
    liveText.textContent = text;
    liveError.hidden = !live.error;
    liveError.textContent = live.error || '';
    livePanel.dataset.state = ready ? 'ready' : status ? 'blocked' : 'unavailable';
    armLiveButton.textContent = active.length
      ? `Re-arm ${summary.commands} armable command${summary.commands === 1 ? '' : 's'}`
      : `Arm ${summary.commands} armable command${summary.commands === 1 ? '' : 's'}`;
    armLiveButton.title = saved.skipped.length
      ? `${saved.skipped.length} saved class${saved.skipped.length === 1 ? '' : 'es'} cannot be armed: ${saved.skipped.map(item => item.reason).join(' · ')}`
      : 'Arm all saved catalog edits that have a proven editable field.';
    armLiveButton.disabled = live.busy || !ready || summary.commands === 0 || saved.conflicts.length > 0;
    disarmLiveButton.disabled = live.busy || status?.ready !== true || active.length === 0;
    liveRefreshButton.disabled = live.busy;
    updateLiveNote(saved);
  }

  async function refreshLive() {
    if (!catalog) return null;
    if (typeof location === 'undefined' || !/^https?:$/.test(String(location.protocol || ''))) {
      live.status = null;
      live.error = 'Live bridge status is unavailable outside an HTTP-served page.';
      renderLive();
      return null;
    }
    try {
      const response = await fetch('/api/bridge/status', {method: 'GET', credentials: 'same-origin',
        cache: 'no-store', signal: AbortSignal.timeout(7000)});
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const value = await response.json();
      if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid bridge status');
      live.status = value;
      live.error = null;
    } catch (error) {
      live.status = null;
      live.error = `Live bridge status unavailable: ${error.message}`;
    }
    renderLive();
    return live.status;
  }

  async function postBridge(command) {
    const token = live.status?.csrfToken;
    if (!token) throw new Error('No live bridge CSRF token is available.');
    const response = await fetch('/api/bridge/command', {method: 'POST', credentials: 'same-origin', cache: 'no-store',
      headers: {'Content-Type': 'application/json', 'X-Packet-Studio-CSRF': token},
      body: JSON.stringify(command), signal: AbortSignal.timeout(15000)});
    const value = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(value.error || `Bridge command returned HTTP ${response.status}`);
    if (!value || value.state !== 'queued') throw new Error('Bridge command did not report a queued canonical request.');
    return value;
  }

  async function armSaved({automatic = false} = {}) {
    if (!catalog) return;
    const saved = savedSnapshot();
    if (saved.conflicts.length) {
      live.error = `Conflicting saved edits for ${saved.conflicts.map(item => item.command).join(', ')}; resolve them before arming.`;
      renderLive();
      return;
    }
    if (!saved.rules.length) {
      if (!automatic) {
        live.error = 'No saved catalog edits have a proven editable field.';
        renderLive();
      }
      return;
    }
    if (live.status?.canCatalogArm !== true) {
      live.error = live.status?.catalogReason || 'The live bridge cannot accept catalog rules.';
      renderLive();
      return;
    }
    const summary = catalogArmSummary(saved.rules);
    if (!automatic && !view.confirm(
      `Arm ${summary.fields} saved field edit${summary.fields === 1 ? '' : 's'} across ${summary.commands} catalog command${summary.commands === 1 ? '' : 's'}?\n\n`
      + 'Every future genuine request for those commands is edited in place and forwarded immediately without a manual hold. '
      + 'Every other command passes through unchanged. Only catalog-proven editable fields are included. Old packets are never replayed.'
      + (summary.experimental ? ` ${summary.experimental} field${summary.experimental === 1 ? '' : 's'} use experimental wire types and may change the request length.` : ''))) return;
    live.busy = true;
    live.error = null;
    live.queued = null;
    renderLive();
    try {
      const result = await postBridge(buildCatalogArmCommand(saved.rules));
      live.queued = result.id || 'queued';
      view.setTimeout(() => { live.queued = null; void refreshLive(); }, 1200);
    } catch (error) {
      live.error = `Catalog arm failed: ${error.message}`;
    } finally {
      live.busy = false;
      renderLive();
    }
  }

  async function disarmLive() {
    if (live.status?.ready !== true) return;
    if (!view.confirm('Disarm catalog-wide live edits? Future matching requests pass through unchanged. Requests already sent are not reverted, and existing manual holds stay separate.')) return;
    live.busy = true;
    live.error = null;
    renderLive();
    try {
      await postBridge({op: 'disarm'});
      live.queued = null;
      view.setTimeout(() => { void refreshLive(); }, 800);
    } catch (error) {
      live.error = `Disarm failed: ${error.message}`;
    } finally {
      live.busy = false;
      renderLive();
    }
  }

  function maybeSyncLive() {
    if (!(Number(live.status?.catalog_rule_count) > 0)) return;
    view.clearTimeout(live.syncTimer);
    live.syncTimer = view.setTimeout(() => {
      live.syncTimer = null;
      void armSaved({automatic: true});
    }, 450);
  }

  function scheduleLivePoll() {
    view.clearTimeout(live.timer);
    live.timer = null;
    if (typeof location === 'undefined' || !/^https?:$/.test(String(location.protocol || ''))) return;
    live.timer = view.setTimeout(async () => {
      await refreshLive();
      if (dialog.open) scheduleLivePoll();
    }, 2500);
  }

  function saveRaw(record) {
    const saved = persistLocalDraft(storage, catalog.source_sha256, selected, record.draft);
    record.error = saved.error;
    record.saved = saved.ok;
  }

  function replaceRaw(raw) {
    const record = currentRecord();
    if (!record) return;
    record.draft = {...record.draft, raw};
    for (const [name, nodes] of fieldNodes) nodes.input.value = raw[name] ?? '';
    saveRaw(record);
    refreshDraft();
  }

  function refreshDraft() {
    const record = currentRecord();
    if (!record) return;
    const evaluated = evaluateLocalDraft(selected, record.draft.raw, catalog.source_sha256);
    for (const result of evaluated.fields) {
      const nodes = fieldNodes.get(result.field.name);
      if (!nodes) continue;
      nodes.row.dataset.state = result.status;
      nodes.feedback.textContent = result.message;
      nodes.input.setAttribute('aria-invalid', String(result.status === 'invalid'));
    }
    const pending = isLocalDraftPending(record.draft);
    dirtyBadge.textContent = pending ? 'Pending local changes' : record.draft.applied ? 'Matches local snapshot' : 'No applied snapshot';
    dirtyBadge.dataset.pending = String(pending);
    rawPreview.textContent = JSON.stringify(record.draft.raw, null, 2);
    currentPreview.textContent = evaluated.invalid ? `Proposal unavailable: ${evaluated.invalid} invalid input${evaluated.invalid === 1 ? '' : 's'}. Raw text is retained.`
      : evaluated.error ? `Proposal unavailable: ${evaluated.error}` : prettyTypedJSON(evaluated.proposal);
    currentPreview.dataset.state = evaluated.invalid || evaluated.error ? 'invalid' : evaluated.incompatible ? 'incompatible' : 'compatible';
    const applied = record.draft.applied;
    appliedPreview.textContent = applied ? prettyTypedJSON(JSON.parse(applied.typed_json)) : 'No snapshot has been applied to this browser’s local storage.';
    appliedTime.textContent = applied ? `Applied locally: ${applied.applied_at || 'time unavailable'} · separate from current raw input` : 'Apply stores a snapshot here only. It never changes active game configuration.';
    appliedRawDetails.hidden = !applied;
    appliedRaw.textContent = applied ? JSON.stringify(applied.raw, null, 2) : '';
    applyButton.disabled = !evaluated.canApply;
    applyButton.dataset.state = evaluated.incompatible ? 'incompatible' : 'compatible';
    applyButton.title = !evaluated.canApply ? 'Invalid input, an abstract class, or unresolved metadata cannot be applied.' : 'Store this typed proposal only in this browser’s local storage.';
    restoreButton.disabled = !applied || !pending;
    clearButton.disabled = !Object.values(record.draft.raw).some(raw => raw !== '');
    status.dataset.error = String(Boolean(record.error));
    status.textContent = record.error ? `${record.error} Current raw input remains in page memory; the last confirmed snapshot is unchanged.`
      : `${record.saved ? 'Raw drafts saved in this browser.' : 'Raw draft in page memory.'} ${pending ? 'Apply is pending.' : applied ? 'Local snapshot is current.' : 'Nothing applied yet.'}${evaluated.incompatible ? ` ${evaluated.incompatible} incompatible proposal${evaluated.incompatible === 1 ? '' : 's'} can be saved locally; this does not imply acceptance.` : ''}`;
  }

  function renderSelected() {
    const record = currentRecord();
    fieldNodes.clear();
    fieldsHost.replaceChildren();
    metadataValues.replaceChildren();
    if (!selected || !record) {
      identity.textContent = 'No catalog entry available.';
      applyButton.disabled = clearButton.disabled = restoreButton.disabled = true;
      return;
    }
    classSelect.value = String(catalog.entries.indexOf(selected));
    identity.textContent = `Class ID ${selected.class_id} · TDI ${selected.tdi ?? 'unavailable'} · ${selected.state} · ${selected.abstract ? 'abstract' : 'concrete'} · ${selected.fields.length} fields`;
    const facts = [
      ['Source class', selected.class], ['Namespace', selected.namespace], ['Supplied name', selected.supplied_name],
      ['Native name', selected.native_name], ['Name verification', selected.name_verified ? 'Verified native name' : 'Not verified'],
      ['Name comparison', selected.name_differs ? 'Supplied and native names differ' : selected.native_name ? 'No difference flagged' : 'Native name unavailable'],
      ['Source index', selected.source_index], ['Metadata state', selected.state],
      ['Required context', (selected.requires_context || []).join(', ') || 'None listed'],
      ['Catalog revision', catalog.revision], ['Source SHA-256', catalog.source_sha256],
    ];
    for (const [name,value] of facts) metadataValues.append(make('dt', '', name), make('dd', '', value == null || value === '' ? 'Not supplied' : String(value)));
    entryReason.textContent = [selected.abstract ? 'Abstract class: metadata remains selectable; no local application is available.' : '', selected.reason || '', (selected.requires_context || []).length ? `Required context: ${selected.requires_context.join(', ')}.` : ''].filter(Boolean).join(' ');
    entryReason.hidden = !entryReason.textContent;
    for (const [index,field] of selected.fields.entries()) {
      const row = make('div', 'cw-field');
      row.dataset.fieldName = field.name;
      const labelArea = make('div', 'cw-field-label');
      const id = `catalog-field-${index}`;
      labelArea.append(make('label', 'cw-field-name', field.name, {for:id}), make('small', 'cw-field-constraint', fieldConstraintText(field)));
      if (field.legacy_alias && field.legacy_alias !== field.name) labelArea.append(make('small', 'cw-field-alias', `Legacy alias: ${field.legacy_alias} (display only)`));
      const inputKind = fieldInputKind(field);
      const input = make(['string','list','map','composite'].includes(inputKind) ? 'textarea' : 'input', 'cw-field-input', '', {id, autocomplete:'off', spellcheck:'false', 'aria-describedby':`${id}-feedback`});
      if (input.tagName.toLowerCase() === 'textarea') input.rows = 2;
      else input.type = 'text';
      input.value = record.draft.raw[field.name] ?? '';
      input.disabled = selected.abstract || field.editable !== true || !inputKind;
      input.placeholder = input.disabled ? 'Unresolved · read-only' : 'Blank preserves / no proposed value';
      input.setAttribute('data-field-name', field.name);
      const feedback = make('p', 'cw-field-feedback', '', {id:`${id}-feedback`});
      const controlArea = make('div', 'cw-field-control');
      controlArea.append(input, feedback);
      if (field.requires_context?.length) controlArea.append(make('p', 'cw-field-context', `Context: ${field.requires_context.join(', ')}`));
      row.append(labelArea, controlArea);
      fieldsHost.append(row);
      fieldNodes.set(field.name, {row,input,feedback});
      input.addEventListener('input', () => {
        record.draft.raw = {...record.draft.raw, [field.name]:input.value};
        saveRaw(record);
        refreshDraft();
      });
    }
    if (!selected.fields.length) fieldsHost.append(make('p', 'cw-empty', 'No source fields are listed for this class. No values are inferred.'));
    inspectorScroll.scrollTop = 0;
    refreshDraft();
    updateSelection();
    updateLiveNote();
  }

  function updateSelection() {
    for (const [entry,row] of rowNodes) row.setAttribute('aria-selected', String(entry === selected));
    const selectedRow = rowNodes.get(selected);
    if (selectedRow) list.setAttribute('aria-activedescendant', selectedRow.id);
    else list.removeAttribute('aria-activedescendant');
    selectionNote.textContent = selected && !filtered.includes(selected) ? 'Selected class is outside the current filter. Its draft is retained.' : 'Selection changes never discard drafts. Arrow keys navigate the class list.';
  }

  function selectEntry(entry) {
    if (!entry || entry === selected) return;
    selected = entry;
    renderSelected();
  }

  function renderList() {
    if (!catalog) return;
    filtered = filterCatalogEntries(catalog.entries, search.value, stateFilter.value);
    count.textContent = `${filtered.length} matching / ${catalog.entries.length} total entries`;
    list.replaceChildren();
    rowNodes.clear();
    for (const entry of filtered) {
      const row = make('div', 'cw-entry', '', {role:'option', id:`catalog-row-${catalog.entries.indexOf(entry)}`, 'aria-selected':String(entry === selected)});
      row.append(make('span', 'cw-row-name', entry.supplied_name || entry.native_name || entry.class || '(unnamed class)'),
        make('span', 'cw-row-native', entry.native_name || entry.class || 'Native name unavailable'),
        make('span', 'cw-row-meta', `ID ${entry.class_id} · TDI ${entry.tdi ?? '—'} · ${entry.state}${entry.abstract ? ' · abstract' : ''}`));
      row.title = [entry.class,entry.supplied_name,entry.native_name].filter(Boolean).join(' · ');
      row.addEventListener('click', () => { selectEntry(entry); list.focus({preventScroll:true}); });
      list.append(row);
      rowNodes.set(entry,row);
    }
    listEmpty.hidden = filtered.length !== 0;
    updateSelection();
  }

  async function loadCatalog() {
    if (pendingLoad) return pendingLoad;
    loading.hidden = false;
    retryButton.hidden = true;
    loadMessage.textContent = 'Opening local catalog metadata…';
    pendingLoad = (async () => {
      try {
        const response = await fetch('./catalog-data.json', {method:'GET', credentials:'omit', mode:'same-origin', cache:'no-store', redirect:'error'});
        if (!response.ok) throw new Error(`Metadata load returned HTTP ${response.status}.`);
        catalog = validateLocalCatalog(await response.json());
        const summary = catalogSummary(catalog.entries);
        sourceInfo.textContent = `${summary.concrete} concrete · ${summary.abstract} abstract · ${summary.fields} source fields. Counts reflect the loaded catalog; no class variants are collapsed.`;
        stateFilter.replaceChildren(option('all', 'All metadata states'));
        for (const [state,total] of Object.entries(summary.states).sort(([a],[b]) => a.localeCompare(b))) stateFilter.append(option(state, `${state} (${total})`));
        classSelect.replaceChildren();
        catalog.entries.forEach((entry,index) => classSelect.append(option(index, `${entry.supplied_name || entry.native_name || entry.class} · ${entry.class} · ID ${entry.class_id} · TDI ${entry.tdi ?? '—'} · ${entry.state}${entry.abstract ? ' · abstract' : ''}`)));
        selected = defaultCatalogEntry(catalog.entries);
        renderList();
        renderSelected();
        loading.hidden = true;
        body.hidden = false;
        renderLive();
        if (dialog.open) search.focus();
        void refreshLive();
      } catch (error) {
        catalog = null;
        loadMessage.textContent = `Catalog unavailable. ${error.message} No fallback metadata or field values have been invented.`;
        retryButton.hidden = false;
      } finally { pendingLoad = null; }
    })();
    return pendingLoad;
  }

  async function open() {
    if (!dialog.open) {
      returnFocus = doc.activeElement && doc.activeElement !== doc.body ? doc.activeElement : trigger;
      dialog.showModal();
      trigger.setAttribute('aria-expanded', 'true');
    }
    if (!catalog) await loadCatalog();
    else search.focus();
    scheduleLivePoll();
  }

  function close() {
    view.clearTimeout(live.timer);
    view.clearTimeout(live.syncTimer);
    live.timer = live.syncTimer = null;
    if (dialog.open) dialog.close();
  }
  dialog.addEventListener('close', () => {
    view.clearTimeout(live.timer);
    live.timer = null;
    trigger.setAttribute('aria-expanded', 'false');
    (returnFocus?.isConnected ? returnFocus : trigger).focus({preventScroll:true});
  });
  dialog.addEventListener('cancel', event => { event.preventDefault(); close(); });
  for (const type of ['keydown','keyup','keypress']) dialog.addEventListener(type, event => {
    event.stopPropagation();
    if (type === 'keydown' && event.key === 'Escape') { event.preventDefault(); close(); }
  });
  list.addEventListener('keydown', event => {
    if (!filtered.length) return;
    const index = filtered.indexOf(selected);
    let next;
    if (event.key === 'ArrowDown') next = index < 0 ? 0 : Math.min(index + 1, filtered.length - 1);
    else if (event.key === 'ArrowUp') next = index < 0 ? filtered.length - 1 : Math.max(index - 1, 0);
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = filtered.length - 1;
    else if (event.key === 'Enter') { event.preventDefault(); [...fieldNodes.values()].find(nodes => !nodes.input.disabled)?.input.focus(); return; }
    else return;
    event.preventDefault();
    selectEntry(filtered[next]);
    const row = rowNodes.get(selected);
    if (row.offsetTop < list.scrollTop) list.scrollTop = row.offsetTop;
    else if (row.offsetTop + row.offsetHeight > list.scrollTop + list.clientHeight) list.scrollTop = row.offsetTop + row.offsetHeight - list.clientHeight;
  });
  search.addEventListener('input', renderList);
  stateFilter.addEventListener('change', renderList);
  classSelect.addEventListener('change', () => selectEntry(catalog?.entries[Number(classSelect.value)]));
  trigger.addEventListener('click', () => { void open(); });
  const controller = {open, close, dialog, get ready(){return pendingLoad || Promise.resolve();}};
  installedDocuments.set(doc, controller);
  if (trigger.dataset.autoOpen === 'true') void open();
  return controller;
}

if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => installCatalogWorkbench(document), {once:true});
  else installCatalogWorkbench(document);
}
