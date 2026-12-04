// Pure packet/draft model. It never opens sockets or forwards traffic.
export function createLiveBuffer(snapshot, limit = 5000) {
  if (snapshot.mode !== 'live' || !Array.isArray(snapshot.packets)) throw new Error('Invalid live snapshot.');
  if (!Number.isInteger(limit) || limit < 1 || limit > 50000) throw new Error('Invalid live buffer limit.');
  const unique = new Map(snapshot.packets.map(packet => [packet.id, packet]));
  return {sessionId: snapshot.session?.id ?? null, packets: [...unique.values()].slice(-limit), limit,
    totalSeen: snapshot.totalSeen ?? unique.size, cursor: snapshot.cursor?.after ?? snapshot.packets.at(-1)?.id ?? 0};
}

export function appendLivePacket(buffer, packet) {
  if (!Number.isSafeInteger(packet.id) || packet.id < 1) throw new Error('Invalid live packet ID.');
  if (packet.captureSessionId !== buffer.sessionId) throw new Error('Capture session changed; a new snapshot is required.');
  if (packet.id <= buffer.cursor) return buffer;
  return {...buffer, packets: [...buffer.packets, packet].slice(-buffer.limit), totalSeen: buffer.totalSeen + 1, cursor: packet.id};
}
const INTEGER_RANGES = {int8: [-128, 127], uint8: [0, 255], int16: [-32768, 32767], uint16: [0, 65535], int32: [-2147483648, 2147483647], uint32: [0, 4294967295], int64: [Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER], uint64: [0, Number.MAX_SAFE_INTEGER]};
export function semanticArguments(semantic) {
  const args = Array.isArray(semantic?.arguments) ? semantic.arguments : Object.entries(semantic?.arguments || {}).map(([name, value]) => typeof value === 'object' && value !== null ? {name, ...value} : {name, value});
  return args.map(arg => {
    const type = String(arg.type || '').replace(/^System\./, '').toLowerCase();
    const typeRange = INTEGER_RANGES[type];
    const range = typeRange && [Number.isSafeInteger(arg.minimum) ? Math.max(typeRange[0], arg.minimum) : typeRange[0], Number.isSafeInteger(arg.maximum) ? Math.min(typeRange[1], arg.maximum) : typeRange[1]];
    const fieldProof = arg.editable === true && Number.isInteger(arg.bit_offset) && Number.isInteger(arg.bit_width) && arg.bit_width > 0 && Number.isSafeInteger(arg.minimum) && Number.isSafeInteger(arg.maximum);
    const editable = Boolean(range && Number.isSafeInteger(arg.value) && arg.editable !== false && (semantic.complete === true || arg.proven === true || fieldProof));
    return {...arg, type, editable, range};
  });
}

export function applySemanticEdit(draft, semantic, name, value) {
  const argument = semanticArguments(semantic).find(arg => arg.name === name && arg.editable);
  if (!argument) throw new Error('This field has no proven editable integer schema.');
  if (!/^-?\d+$/.test(String(value))) throw new Error('Enter a decimal integer.');
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number < argument.range[0] || number > argument.range[1]) throw new Error(`Integer outside the ${argument.range.join('–')} range.`);
  return {...draft, semanticEdits: {...draft.semanticEdits, [name]: number}, semanticEncoded: false};
}

export function normalizeHex(value) {
  const hex = String(value).replace(/\s/g, '').toLowerCase();
  if (!hex) throw new Error('Payload cannot be empty.');
  if (!/^[0-9a-f]+$/.test(hex)) throw new Error('Use hexadecimal digits (0–9, a–f) and whitespace only.');
  if (hex.length % 2) throw new Error('Enter a complete byte: two hexadecimal digits per byte.');
  if (hex.length / 2 > 65507) throw new Error('UDP payload cannot exceed 65507 bytes.');
  return hex;
}

export function filterPackets(packets, filters = {}) {
  const terms = String(filters.query || '').trim().toLowerCase().split(/\s+/).filter(Boolean).map(term => term.replace(/^#/, ''));
  return packets.filter(packet => {
    if (filters.direction && filters.direction !== 'all' && packet.direction !== filters.direction) return false;
    if (filters.message && filters.message !== 'all' && !packet.labels.includes(filters.message)) return false;
    if (filters.preset === 'laundering' && !packet.labels.some(label => label.startsWith('laundering_'))) return false;
    if (filters.preset === 'named' && !packet.labels.length) return false;
    if (filters.preset === 'control' && !packet.commands.every(command => !command.name.startsWith('SEND_'))) return false;
    if (filters.heldOnly && !filters.heldIds?.has(packet.id)) return false;
    if (Number.isFinite(filters.until) && packet.elapsed > filters.until) return false;
    if (!terms.length) return true;
    const haystack = [packet.id, packet.label, ...packet.labels, packet.source, packet.destination, ...packet.commands.flatMap(command => [command.name, command.channel, command.reliableSequence])].join(' ').toLowerCase();
    return terms.every(term => haystack.includes(term));
  });
}

export function virtualWindow(count, scrollTop, height, rowHeight = 35) {
  const size = Math.min(100, Math.max(1, Math.ceil(height / rowHeight)) + 12, count);
  const start = Math.min(Math.max(0, count - size), Math.max(0, Math.floor(scrollTop / rowHeight) - 6));
  return {start, end: start + size, offset: start * rowHeight, totalHeight: count * rowHeight};
}

export const MAX_HELD = 100;

export function queueAction(queue, action) {
  if (action.type === 'clear') return [];
  if (action.type === 'remove') return queue.filter(draft => draft.packetId !== action.packetId);
  if (action.type !== 'save') throw new Error('Unsupported queue action.');
  if (!action.draft?.valid) throw new Error('Invalid draft cannot be held.');
  const payloadHex = normalizeHex(action.draft.payloadHex);
  const originalHex = normalizeHex(action.draft.originalHex);
  const draft = {...structuredClone(action.draft), payloadHex, originalHex, parsed: parsePayload(payloadHex), edited: payloadHex !== originalHex};
  const existing = queue.findIndex(item => item.packetId === draft.packetId);
  if (existing < 0 && queue.length >= MAX_HELD) throw new Error('The local preview queue holds at most 100 packets. Narrow the filter or remove a draft.');
  if (existing < 0) return [...queue, draft];
  return queue.map((item, index) => index === existing ? draft : item);
}

export function previewQueue(queue, timeUtc) {
  if (!queue.length) throw new Error('Held preview queue is empty. Save a packet first.');
  const checked = queue.map(draft => {
    if (!draft.valid) throw new Error(`Invalid draft for packet ${draft.packetId}.`);
    const hex = normalizeHex(draft.payloadHex);
    parsePayload(hex);
    return {packetId: draft.packetId, bytes: hex.length / 2, edited: hex !== normalizeHex(draft.originalHex), changedBytes: byteDiff(draft.originalHex, hex).filter(byte => byte.changed).length};
  });
  return {mode: 'preview', timeUtc, sent: false, packetCount: checked.length, bytes: checked.reduce((sum, packet) => sum + packet.bytes, 0), editedCount: checked.filter(packet => packet.edited).length, packets: checked, pipeline: {parsed: 'ready', draft: 'valid', sequence: 'backend-pending', checksum: 'backend-pending', liveSend: 'disconnected'}};
}

export function byteDiff(beforeHex, afterHex) {
  const before = normalizeHex(beforeHex).match(/../g);
  const after = normalizeHex(afterHex).match(/../g);
  return Array.from({length: Math.max(before.length, after.length)}, (_, offset) => ({offset, before: before[offset] ?? null, after: after[offset] ?? null, changed: before[offset] !== after[offset]}));
}

export function createDraft(packet) {
  const payloadHex = normalizeHex(packet.payloadHex);
  return {packetId: packet.id, label: packet.label, originalHex: payloadHex, payloadHex, parsed: parsePayload(payloadHex), edited: false, valid: true, semanticCommands: structuredClone(packet.semanticCommands || []), semanticEdits: {}, semanticEncoded: false};
}

export function applyEdit(draft, target, value, commandIndex = 0) {
  let hex = normalizeHex(draft.payloadHex);
  const parsed = parsePayload(hex);
  if (target === 'payload') {
    hex = normalizeHex(value);
  } else {
    const bits = target === 'appCounter' ? 32 : 16;
    if (!/^\d+$/.test(String(value))) throw new Error(`Enter a decimal integer in the 0–${2 ** bits - 1} range.`);
    const number = Number(value);
    if (!Number.isSafeInteger(number) || number < 0 || number > 2 ** bits - 1) throw new Error(`Value outside the 0–${2 ** bits - 1} range.`);
    const command = parsed.commands[commandIndex];
    let offset;
    let replacement;
    if (target === 'sequence') {
      if (!command) throw new Error('Selected ENet command is not present.');
      offset = command.offset + 2;
      replacement = number.toString(16).padStart(4, '0');
    } else if (target === 'sentTime') {
      if (!parsed.has_sent_time) throw new Error('Sent time is not present in this recorded packet.');
      offset = 2;
      replacement = number.toString(16).padStart(4, '0');
    } else if (target === 'appCounter') {
      if (!command?.application?.label) throw new Error('Observed app-counter location is not established for this command.');
      offset = command.offset + command.header_bytes + 1;
      replacement = number.toString(16).padStart(8, '0').match(/../g).reverse().join('');
    } else {
      throw new Error(`Unsupported editing target: ${target}.`);
    }
    hex = hex.slice(0, offset * 2) + replacement + hex.slice(offset * 2 + replacement.length);
  }
  return {...draft, payloadHex: hex, parsed: parsePayload(hex), edited: hex !== draft.originalHex, valid: true};
}

const COMMANDS = {1: ['ACKNOWLEDGE', 8], 2: ['CONNECT', 48], 3: ['VERIFY_CONNECT', 44], 4: ['DISCONNECT', 8], 5: ['PING', 4], 6: ['SEND_RELIABLE', 6], 7: ['SEND_UNRELIABLE', 8], 8: ['SEND_FRAGMENT', 24], 9: ['SEND_UNSEQUENCED', 8], 10: ['BANDWIDTH_LIMIT', 12], 11: ['THROTTLE_CONFIGURE', 16], 12: ['SEND_UNRELIABLE_FRAGMENT', 24]};

// Display-only port of the existing read-only enet_reader framing rules.
export function parsePayload(value) {
  const hex = normalizeHex(value);
  const bytes = Uint8Array.from(hex.match(/../g), byte => parseInt(byte, 16));
  const view = new DataView(bytes.buffer);
  const u16 = offset => view.getUint16(offset, false);
  const sliceHex = (start, end) => hex.slice(start * 2, end * 2);
  if (bytes.length < 2) throw new Error('Truncated ENet peer header.');
  const peer = u16(0);
  const sent = Boolean(peer & 0x8000);
  const base = sent ? 4 : 2;
  if (bytes.length < base + 4) throw new Error('Truncated sent-time/checksum header.');
  if (peer & 0x4000) throw new Error('Compressed ENet frames need a matching decompressor; not guessed.');
  const parsed = {protocol: 'ENet', peer_id: peer & 0xfff, session_id: (peer >> 12) & 3, has_sent_time: sent, sent_time: sent ? u16(2) : null, checksum_field_hex: sliceHex(base, base + 4), checksum_verified: false, header_bytes: base + 4, commands: []};
  let offset = parsed.header_bytes;
  while (offset < bytes.length) {
    if (parsed.commands.length >= 32) throw new Error('More commands than the ENet protocol bound.');
    if (bytes.length - offset < 4) throw new Error('Truncated command header.');
    const flags = bytes[offset];
    const id = flags & 15;
    if (!COMMANDS[id]) throw new Error(`Unsupported/invalid command ${id} at offset ${offset}.`);
    const [name, fixed] = COMMANDS[id];
    if (bytes.length - offset < fixed) throw new Error(`Truncated ${name} header.`);
    const length = id === 6 ? u16(offset + 4) : [7, 8, 9, 12].includes(id) ? u16(offset + 6) : 0;
    const end = offset + fixed + length;
    if (end > bytes.length) throw new Error(`Truncated ${name} payload: expected ${length} bytes.`);
    let application = null;
    if ([6, 7, 9].includes(id)) {
      const data = bytes.slice(offset + fixed, end);
      const ascii = String.fromCharCode(...data);
      application = {label: null, label_confidence: null, amount: null, amount_note: 'No amount field has been established from the available schema.', readable_strings: (ascii.match(/[A-Za-z_][A-Za-z0-9_]{3,119}/g) || []).slice(0, 24), data_hex: sliceHex(offset + fixed, end)};
      if (data.length >= 13 && data[0] === 1) {
        const laneLength = (data[5] | (data[6] << 8)) & 0x1ff;
        if (laneLength > 0 && laneLength <= 256 && data.length >= 13 + laneLength) {
          const name = ascii.slice(13, 13 + laneLength);
          if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
            Object.assign(application, {label: name, label_confidence: 'reserved-lane name', name_offset: 13, name_length: laneLength, opaque_prefix_hex: sliceHex(offset + fixed, offset + fixed + 13)});
          }
        } else if (data[5] > 0 && data.length === 13 + data[5]) {
          const name = ascii.slice(13);
          if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
            Object.assign(application, {label: name, label_confidence: 'observed named-message layout', name_offset: 13, name_length: data[5], opaque_prefix_hex: sliceHex(offset + fixed, offset + fixed + 13)});
          }
        }
      }
    }
    const command = {offset, name, command_id: id, channel: bytes[offset + 1], acknowledge: Boolean(flags & 0x80), unsequenced_flag: Boolean(flags & 0x40), reliable_sequence: u16(offset + 2), reliable_sequence_hex: u16(offset + 2).toString(16).padStart(4, '0'), header_bytes: fixed, data_length: length, application};
    if (id === 1) Object.assign(command, {acknowledged_sequence: u16(offset + 4), acknowledged_sent_time: u16(offset + 6)});
    parsed.commands.push(command);
    offset = end;
  }
  if (!parsed.commands.length) throw new Error('No ENet commands in frame.');
  parsed.parsed_bytes = offset;
  return parsed;
}

export function importCapture(text) {
  const ids = new Set();
  const packets = [];
  for (const [index, line] of String(text).replace(/^\uFEFF/, '').split(/\r?\n/).entries()) {
    if (!line.trim()) continue;
    try {
      const row = JSON.parse(line);
      if (!Number.isSafeInteger(row.id) || row.id < 1) throw new Error('Packet ID must be a positive integer.');
      if (ids.has(row.id)) throw new Error(`Duplicate packet ID ${row.id}.`);
      if (row.proto !== 'UDP' || !['in', 'out'].includes(row.direction)) throw new Error('Only recorded UDP in/out packets are supported.');
      if (!Number.isFinite(row.elapsed_seconds) || !Number.isFinite(Date.parse(row.time_utc))) throw new Error('Invalid recorded time.');
      const payloadHex = normalizeHex(row.payload_hex);
      if (payloadHex.length / 2 !== row.payload_bytes) throw new Error('Payload byte count does not match the recorded hex.');
      const parsed = parsePayload(payloadHex);
      const knownLabels = new Set(['laundering_put', 'laundering_take_dirty', 'laundering_take', 'battle_input', 'ack_update', 'anti_cheat_client_to_server', 'anti_cheat_server_to_client']);
      const labels = [...new Set(parsed.commands.flatMap(command => command.application ? [command.application.label, ...command.application.readable_strings.filter(text => knownLabels.has(text))].filter(Boolean) : []))].sort((a, b) => Number(b.startsWith('laundering_')) - Number(a.startsWith('laundering_')) || a.localeCompare(b));
      let candidate = null;
      for (const command of parsed.commands) {
        const dataHex = command.application?.data_hex;
        if (command.name !== 'SEND_RELIABLE' || command.channel !== 0 || !dataHex?.startsWith('01') || dataHex.length < 10) continue;
        const observed = parseInt(dataHex.slice(2, 10).match(/../g).reverse().join(''), 16);
        if ((observed + 1) % 65536 === command.reliable_sequence) { candidate = observed; break; }
      }
      packets.push({id: row.id, timeUtc: row.time_utc, elapsed: row.elapsed_seconds, direction: row.direction, source: `${row.src}:${row.sport}`, destination: `${row.dst}:${row.dport}`, bytes: row.payload_bytes, labels, label: labels[0] || parsed.commands[0].name, commands: parsed.commands.map(command => ({name: command.name, channel: command.channel, reliableSequence: command.reliable_sequence, dataBytes: command.data_length})), appCounterCandidate: candidate, checksumStatus: 'unverified', payloadHex, parsed, annotations: {amount: null, amountNote: 'No amount field has been established from the available schema.', appCounterConfidence: 'observed relationship, not full schema', checksumNote: 'Recorded bytes only. Checksum unverified; no checksum backend is connected.'}});
      ids.add(row.id);
    } catch (error) {
      throw new Error(`Line ${index + 1}: ${error.message}`);
    }
  }
  if (!packets.length) throw new Error('No recorded UDP packets found.');
  const counts = new Map();
  for (const packet of packets) for (const label of packet.labels) counts.set(label, (counts.get(label) || 0) + 1);
  const times = packets.map(packet => Date.parse(packet.timeUtc));
  const start = Math.min(...times);
  const end = Math.max(...times);
  const remote = packets.find(packet => packet.direction === 'out')?.destination || packets[0].source;
  return {mode: 'design-preview', liveConnected: false, session: {id: 'local-import', title: 'Imported recording', packetCount: packets.length, startUtc: new Date(start).toISOString(), endUtc: new Date(end).toISOString(), durationSeconds: (end - start) / 1000, remote, source: 'Local JSONL · browser memory only', capturePath: ''}, packets, messages: [...counts].map(([name, count]) => ({name, count})).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))};
}
