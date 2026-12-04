"""Stateless offline codecs for the observed checksum-enabled ENet framing.

The caller supplies an isolated ledger clone and owns validation/commit, checksum
repair, session freshness, and transport. Every frame is fully prevalidated before
any mapping call. Mapping failures can mutate that disposable clone; this module
does not snapshot, roll back, or commit arbitrary ledger internals. See
``bridge-codec-design.md`` for the exact supported layouts and atomicity contract.
"""
import struct

from enet_reader import parse_enet


TRANSACTION_LABELS = frozenset((b'laundering_put', b'laundering_take_dirty'))


class CodecError(ValueError):
    """Unsupported input framing or a violated ledger/wire contract."""


def _uint(value, bits, name):
    if type(value) is not int or not 0 <= value < (1 << bits):
        raise CodecError(f'{name} must be an unsigned {bits}-bit integer')
    return value


def _application(data, command):
    offset = command['offset'] + command['header_bytes']
    body = data[offset:offset + command['data_length']]
    if len(body) < 13 or body[0] != 1:
        raise CodecError('Unknown or truncated application envelope')
    name_length = body[5]
    name_end = 13 + name_length
    label = body[13:name_end]
    transaction = label in TRANSACTION_LABELS and len(body) == name_end
    opaque_named = label == b'anti_cheat_client_to_server' and len(body) > name_end
    if not (transaction or opaque_named):
        raise CodecError('Unknown or inconsistent application envelope')
    # Only the independently validated outer wrapper u32 is translated. The
    # name, opaque method prefix, and any anti-cheat trailer are never edited.
    counter = struct.unpack_from('<I', body, 1)[0]
    if (counter + 1) & 0xffff != command['reliable_sequence']:
        raise CodecError('Application counter does not match reliable sequence')
    return counter, label.decode('ascii')


def _plan_client(data):
    parsed = parse_enet(data, checksum_bytes=4)
    plan = []
    for command in parsed['commands']:
        if command['channel'] != 0:
            continue
        if command['command_id'] == 8:
            raise CodecError('Reliable channel-zero fragment translation is unsupported')
        if command['command_id'] != 6:
            continue
        if not parsed['has_sent_time']:
            raise CodecError('Reliable frame/template requires a sent-time header')
        if data[command['offset']] != 0x86:
            raise CodecError('Unsupported reliable channel-zero command flags')
        counter, label = _application(data, command)
        plan.append((command, counter, label))
    return parsed, plan


def _client_mapping(mapped):
    if not isinstance(mapped, dict):
        raise CodecError('ledger.map_client must return a dict')
    wire = _uint(mapped.get('wire_sequence'), 16, 'ledger.wire_sequence')
    counter = _uint(mapped.get('app_counter'), 32, 'ledger.app_counter')
    if type(mapped.get('duplicate')) is not bool:
        raise CodecError('ledger.duplicate must be a bool')
    if ((counter + 1) & 0xffff) != wire:
        raise CodecError('ledger app counter does not match mapped reliable sequence')
    return mapped


def rewrite_client_data(data: bytes, ledger) -> tuple[bytes, list[dict]]:
    """Return translated bytes and per-command events using a disposable ledger.

    Only command sequence bytes and application-wrapper bytes 1:5 are writable.
    Original checksum bytes remain untouched; any changed event requires repair.
    """
    _, plan = _plan_client(data)
    result = bytearray(data)
    events = []
    for command, counter, label in plan:
        offset = command['offset']
        mapped = _client_mapping(ledger.map_client(command['reliable_sequence'], counter))
        struct.pack_into('!H', result, offset + 2, mapped['wire_sequence'])
        struct.pack_into('<I', result, offset + 7, mapped['app_counter'])
        changed = (mapped['wire_sequence'] != command['reliable_sequence'] or
                   mapped['app_counter'] != counter)
        events.append({
            'kind': 'client_data', 'command_offset': offset, 'channel': 0,
            'client_sequence': command['reliable_sequence'],
            'wire_sequence': mapped['wire_sequence'],
            'app_counter_before': counter, 'app_counter_after': mapped['app_counter'],
            'label': label, 'duplicate': mapped['duplicate'],
            'changed': changed, 'checksum_repair_required': changed,
        })
    return (data if result == data else bytes(result)), events


def _ack_mapping(mapped):
    required = {'known', 'injected', 'client_sequence', 'token'}
    if not isinstance(mapped, dict) or not required <= mapped.keys():
        raise CodecError('ledger.map_server_ack must return all documented fields')
    if type(mapped['known']) is not bool or type(mapped['injected']) is not bool:
        raise CodecError('ledger ACK known/injected flags must be bools')
    if mapped['injected'] and not mapped['known']:
        raise CodecError('ledger cannot identify an unknown ACK as injected')
    client = mapped['client_sequence']
    if client is not None or (mapped['known'] and not mapped['injected']):
        _uint(client, 16, 'ledger.client_sequence')
    return mapped


def rewrite_server_acks(data: bytes, ledger) -> tuple[bytes | None, list[dict]]:
    """Translate channel-zero ACKs and consume inserted-slot acknowledgements."""
    parsed = parse_enet(data, checksum_bytes=4)
    for command in parsed['commands']:
        if command['command_id'] == 1 and command['channel'] == 0:
            if data[command['offset']] != 1:
                raise CodecError('Unsupported channel-zero ACK flags')
            if command['reliable_sequence'] != command['acknowledged_sequence']:
                raise CodecError('ACK sequence fields disagree; translation is ambiguous')
    parts = []
    events = []
    for command in parsed['commands']:
        offset = command['offset']
        end = offset + command['header_bytes'] + command['data_length']
        original = data[offset:end]
        if command['command_id'] != 1 or command['channel'] != 0:
            parts.append(original)
            continue
        wire = command['acknowledged_sequence']
        mapped = _ack_mapping(ledger.map_server_ack(wire))
        consumed = mapped['known'] and mapped['injected']
        changed = consumed or (mapped['known'] and mapped['client_sequence'] != wire)
        if not consumed:
            if changed:
                translated = bytearray(original)
                struct.pack_into('!HH', translated, 2,
                                 mapped['client_sequence'], mapped['client_sequence'])
                parts.append(bytes(translated))
            else:
                parts.append(original)
        events.append({
            'kind': 'server_ack', 'command_offset': offset, 'channel': 0,
            'wire_sequence': wire, 'client_sequence': mapped['client_sequence'],
            'known': mapped['known'], 'injected': mapped['injected'],
            'token': mapped['token'], 'consumed': consumed,
            'changed': changed, 'checksum_repair_required': changed,
        })
    if not parts:
        return None, events
    result = data[:parsed['header_bytes']] + b''.join(parts)
    return (data if result == data else result), events


def make_injected(template_payload: bytes, slot: dict, sent_time: int, peer_field: int) -> bytes:
    """Build bytes only from a caller-reserved slot; caller MUST repair checksum."""
    _uint(sent_time, 16, 'sent_time')
    _uint(peer_field, 16, 'peer_field')
    if peer_field & 0x4000 or (peer_field & 0x0fff) == 0x0fff:
        raise CodecError('peer_field must be an uncompressed connected peer/session')
    if not isinstance(slot, dict):
        raise CodecError('slot must be a caller-reserved mapping')
    wire = _uint(slot.get('wire_sequence'), 16, 'slot.wire_sequence')
    counter = _uint(slot.get('app_counter'), 32, 'slot.app_counter')
    if ((counter + 1) & 0xffff) != wire:
        raise CodecError('slot counter does not match wire sequence')
    parsed, plan = _plan_client(template_payload)
    if len(parsed['commands']) != 1 or len(plan) != 1 or not parsed['has_sent_time']:
        raise CodecError('Injection template must be one sent-time reliable channel-zero command')
    command, _, label = plan[0]
    if label.encode('ascii') not in TRANSACTION_LABELS:
        raise CodecError('Injection template label is not an eligible transaction')
    result = bytearray(template_payload)
    struct.pack_into('!HH', result, 0, peer_field | 0x8000, sent_time)
    struct.pack_into('!H', result, command['offset'] + 2, wire)
    struct.pack_into('<I', result, command['offset'] + 7, counter)
    return bytes(result)
