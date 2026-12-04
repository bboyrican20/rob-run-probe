"""Read-only ENet framing reader for the observed checksum-enabled UDP stream.
The four checksum bytes are displayed, not cryptographically verified.
Application labels are evidence-based heuristics, not a complete game schema.
"""
import argparse
import json
import pathlib
import re
import struct

COMMANDS = {
    1: ('ACKNOWLEDGE', 8), 2: ('CONNECT', 48), 3: ('VERIFY_CONNECT', 44),
    4: ('DISCONNECT', 8), 5: ('PING', 4), 6: ('SEND_RELIABLE', 6),
    7: ('SEND_UNRELIABLE', 8), 8: ('SEND_FRAGMENT', 24),
    9: ('SEND_UNSEQUENCED', 8), 10: ('BANDWIDTH_LIMIT', 12),
    11: ('THROTTLE_CONFIGURE', 16), 12: ('SEND_UNRELIABLE_FRAGMENT', 24),
}


def application_view(data):
    strings = [m.group().decode('ascii') for m in re.finditer(rb'[A-Za-z_][A-Za-z0-9_]{3,119}', data)][:24]
    view = {'label': None, 'label_confidence': None, 'amount': None,
            'amount_note': 'No amount field has been established from the available schema.',
            'readable_strings': strings, 'data_hex': data.hex()}
    # Application bodies begin with wrapper byte 1 and carry a 9-bit name
    # length in the reserved lane at [5:13], followed by the name at 13.
    # Argument-bearing messages keep that name; the older exact-body check
    # below remains as a narrower fallback for synthetic/bare fixtures.
    if len(data) >= 13 and data[0] == 1:
        lane_length = int.from_bytes(data[5:13], 'little') & 0x1ff
        if 1 <= lane_length <= 256 and len(data) >= 13 + lane_length:
            name = data[13:13 + lane_length]
            if re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]*', name):
                view.update(label=name.decode('ascii'),
                            label_confidence='observed reserved-lane name',
                            name_offset=13, name_length=lane_length,
                            opaque_prefix_hex=data[:13].hex())
        if view['label'] is None:
            n = data[5]
            if n > 0 and len(data) == 13 + n:
                name = data[13:]
                if re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]*', name):
                    view.update(label=name.decode('ascii'),
                                label_confidence='observed named-message layout',
                                name_offset=13, name_length=n,
                                opaque_prefix_hex=data[:13].hex())
    return view


def parse_enet(data, checksum_bytes=4):
    if checksum_bytes not in (0, 4):
        raise ValueError('Checksum field size must be explicitly 0 or 4')
    if len(data) < 2:
        raise ValueError('Truncated ENet peer header')
    peer_field = struct.unpack_from('!H', data)[0]
    sent_time_present = bool(peer_field & 0x8000)
    compressed = bool(peer_field & 0x4000)
    base_length = 4 if sent_time_present else 2
    header_length = base_length + checksum_bytes
    if len(data) < header_length:
        raise ValueError('Truncated sent-time/checksum header')
    if compressed:
        raise ValueError('Compressed ENet frames require a matching decompressor; not guessed')
    result = {'protocol': 'ENet', 'peer_id': peer_field & 0x0fff,
              'session_id': (peer_field >> 12) & 3, 'has_sent_time': sent_time_present,
              'sent_time': struct.unpack_from('!H', data, 2)[0] if sent_time_present else None,
              'checksum_field_hex': data[base_length:header_length].hex(),
              'checksum_verified': False, 'header_bytes': header_length, 'commands': []}
    offset = header_length
    while offset < len(data):
        if len(result['commands']) >= 32:
            raise ValueError('More commands than the ENet protocol bound')
        if len(data) - offset < 4:
            raise ValueError('Truncated command header')
        flags, channel, sequence = struct.unpack_from('!BBH', data, offset)
        command_id = flags & 0x0f
        if command_id not in COMMANDS:
            raise ValueError(f'Unsupported/invalid command {command_id} at offset {offset}')
        name, fixed = COMMANDS[command_id]
        if len(data) - offset < fixed:
            raise ValueError(f'Truncated {name} header')
        length = 0
        if command_id == 6:
            length = struct.unpack_from('!H', data, offset + 4)[0]
        elif command_id in (7, 8, 9, 12):
            length = struct.unpack_from('!H', data, offset + 6)[0]
        end = offset + fixed + length
        if end > len(data):
            raise ValueError(f'Truncated {name} payload: expected {length} bytes')
        command = {'offset': offset, 'name': name, 'command_id': command_id,
                   'channel': channel, 'acknowledge': bool(flags & 0x80),
                   'unsequenced_flag': bool(flags & 0x40),
                   'reliable_sequence': sequence, 'reliable_sequence_hex': f'{sequence:04x}',
                   'header_bytes': fixed, 'data_length': length,
                   'application': application_view(data[offset + fixed:end]) if command_id in (6, 7, 9) else None}
        if command_id == 1:
            acknowledged, sent = struct.unpack_from('!HH', data, offset + 4)
            command.update(acknowledged_sequence=acknowledged, acknowledged_sent_time=sent)
        result['commands'].append(command)
        offset = end
    if not result['commands']:
        raise ValueError('No ENet commands in frame')
    result['parsed_bytes'] = offset
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('capture', type=pathlib.Path, help='Locally captured payloads.jsonl')
    ap.add_argument('--labels-only', action='store_true')
    ap.add_argument('--output', type=pathlib.Path)
    args = ap.parse_args()
    records, failures = [], []
    for line in args.capture.read_text(encoding='utf-8').splitlines():
        row = json.loads(line)
        try:
            parsed = parse_enet(bytes.fromhex(row['payload_hex']))
        except ValueError as exc:
            failures.append({'packet_id': row['id'], 'error': str(exc)})
            continue
        labels = [c['application']['label'] for c in parsed['commands']
                  if c['application'] and c['application']['label']]
        if args.labels_only and not labels:
            continue
        records.append({'packet_id': row['id'], 'time_utc': row['time_utc'],
                        'elapsed_seconds': row['elapsed_seconds'], 'direction': row['direction'],
                        'labels': labels, 'parsed': parsed})
    result = {'records': records, 'parse_failures': failures,
              'limits': 'Framing only; checksum not verified; opaque fields are not amounts or decoded RPC arguments.'}
    if args.output:
        args.output.write_text(json.dumps(result, indent=2), encoding='utf-8')
        print(json.dumps({'written': str(args.output), 'records': len(records), 'parse_failures': len(failures)}))
    else:
        print(json.dumps(result, indent=2))
    return 0 if not failures else 1


if __name__ == '__main__':
    raise SystemExit(main())
