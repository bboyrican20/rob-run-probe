// The stream is real EventSource by default. Injection exists only for tests.
export function semanticSummary(semantic = {}) {
  const amount = semantic.amount;
  const hasValue = amount?.value !== null && amount?.value !== undefined;
  const referencesInventory = !hasValue && amount?.source === 'inventory_slot';
  return {
    schema: semantic.complete === true ? 'Complete · codec evidence' : semantic.state === 'decoded' ? 'Partial · unresolved schema' : 'Unsupported',
    showAmount: hasValue || referencesInventory || String(semantic.command || '').startsWith('laundering_'),
    amount: hasValue ? amount.value : referencesInventory ? 'Not transmitted · inventory slot reference' : 'Not decoded',
    amountUnknown: !hasValue && !referencesInventory
  };
}
export function sameAutoeditRule(first, second) {
  if (!first || !second || first.command !== second.command || first.continuous !== second.continuous) return false;
  const equal = (left,right) => {
    if (Object.is(left,right)) return true;
    if (!left || !right || typeof left !== 'object' || typeof right !== 'object' || Array.isArray(left) !== Array.isArray(right)) return false;
    const keys=Object.keys(left).sort(),other=Object.keys(right).sort();
    return keys.length===other.length && keys.every((key,index)=>key===other[index] && equal(left[key],right[key]));
  };
  return equal(first.edits || {},second.edits || {}) && equal(first.field_types || {},second.field_types || {});
}
export function connectLive(snapshot, handlers) {
  const Source = handlers.EventSource || globalThis.EventSource;
  const cursor = snapshot.cursor || {session: snapshot.session?.id, after: 0};
  const source = new Source(`/api/events?session=${encodeURIComponent(cursor.session || '')}&after=${cursor.after || 0}`);
  for (const [event, callback] of [['packet', 'onPacket'], ['reset', 'onReset'], ['status', 'onStatus'], ['bridge', 'onBridge']]) {
    source.addEventListener(event, message => {
      try { handlers[callback]?.(JSON.parse(message.data)); }
      catch (error) { handlers.onError?.(error); }
    });
  }
  source.onopen = () => handlers.onConnection?.('connected');
  source.onerror = () => handlers.onConnection?.('reconnecting');
  return {close: () => source.close()};
}
