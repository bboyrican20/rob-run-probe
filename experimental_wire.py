"""Pure backend-selected experimental wire interpretations, not server semantics.

Bodies include the existing five-byte RPC header. Automatic UI detection supplies
field_types; this module never guesses a type from text, does I/O, or changes the
canonical semantic_codec. Only the two recovered laundering commands are known.
"""
import math
import struct

try:
    from semantic_codec import decode_command, encode_command
except ModuleNotFoundError as exc:
    if exc.name != 'semantic_codec':
        raise
    # Absolute-path UI imports must not depend on cwd or modify global sys.path.
    import importlib.util
    import pathlib
    _spec = importlib.util.spec_from_file_location(
        'packet_studio_experimental_canonical', pathlib.Path(__file__).with_name('semantic_codec.py'))
    _canonical = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_canonical)
    decode_command, encode_command = _canonical.decode_command, _canonical.encode_command


SUPPORTED_TYPES = frozenset({'string', 'string32', 'int32', 'int64', 'uint32', 'uint64',
                             'float32', 'float64', 'bool'})
_REASON = ('Explicit experimental field interpretation, not the canonical schema; '
           'actual server interpretation and acceptance are unknown.')


class _Malformed(ValueError):
    pass


class _Reader:
    """Replay native reserved-lane positions, not a contiguous bitstream."""
    def __init__(self, body):
        self.body = body
        self.lane = 5
        self.used = 0
        self.tail = 5
        self.lanes = [5]
        self.masks = {5: 0}

    def bits(self, width):
        raw = shift = 0
        segments = []
        while width:
            if self.used == 64:
                self.lane = max(self.lane + 8, self.tail)
                self.tail = self.lane
                self.used = 0
                self.lanes.append(self.lane)
                self.masks[self.lane] = 0
            count = min(width, 64 - self.used)
            start = self.lane * 8 + self.used
            if start + count > len(self.body) * 8:
                raise _Malformed('truncated bit lane')
            word = int.from_bytes(self.body[self.lane:self.lane + 8], 'little')
            raw |= ((word >> self.used) & ((1 << count) - 1)) << shift
            segments.append({'bit_offset': start, 'bit_width': count})
            self.masks[self.lane] |= ((1 << count) - 1) << self.used
            self.used += count
            width -= count
            shift += count
        return raw, segments

    def payload(self, length):
        start = max(self.tail, self.lane + 8)
        if length > 1048576 or start + length > len(self.body):
            raise _Malformed('truncated or oversized payload')
        self.tail = start + length
        return start, self.body[start:self.tail]

    def end(self):
        return max(self.tail, self.lane + (self.used + 7) // 8)

    def padding(self):
        end = self.end()
        return [int.from_bytes(self.body[pos:min(pos + 8, end)], 'little') & ~self.masks[pos]
                for pos in self.lanes]


class _Writer:
    def __init__(self, header, padding):
        self.output = bytearray(header)
        self.padding = padding
        self.index = 0
        self.lane = 5
        self.tail = 5
        self.used = 0
        self.word = padding[0] if padding else 0

    def ensure(self, end):
        if end > len(self.output):
            self.output.extend(b'\x00' * (end - len(self.output)))

    def flush(self, length=8):
        self.ensure(self.lane + length)
        self.output[self.lane:self.lane + length] = self.word.to_bytes(8, 'little')[:length]

    def bits(self, raw, width):
        while width:
            if self.used == 64:
                self.flush()
                self.lane = max(self.lane + 8, self.tail)
                self.tail = self.lane
                self.used = 0
                self.index += 1
                self.word = self.padding[self.index] if self.index < len(self.padding) else 0
            count = min(width, 64 - self.used)
            mask = ((1 << count) - 1) << self.used
            self.word = (self.word & ~mask) | ((raw & ((1 << count) - 1)) << self.used)
            self.used += count
            raw >>= count
            width -= count

    def payload(self, payload):
        start = max(self.tail, self.lane + 8)
        self.ensure(start + len(payload))
        self.output[start:start + len(payload)] = payload
        self.tail = start + len(payload)

    def finish(self):
        end = max(self.tail, self.lane + (self.used + 7) // 8)
        self.flush(min(8, end - self.lane))
        self.ensure(end)
        return bytes(self.output[:end])


def _template(body, slot_count):
    if not isinstance(body, bytes):
        raise TypeError('body must be bytes')
    if len(body) < 13 or len(body) > 4194304 or body[0] != 1:
        return None
    length = int.from_bytes(body[5:13], 'little') & 0x1ff
    if not 1 <= length <= 256 or len(body) < 13 + length:
        return None
    # Ask the canonical codec for its schema, NOT for a verdict on bytes that
    # are deliberately using another layout. In particular, a string length
    # can be an invalid canonical reference code even when the text is valid.
    schema_body = body[:5] + length.to_bytes(8, 'little') + body[13:13 + length]
    return decode_command(schema_body, slot_count=slot_count)


def _types(field_types, template):
    if field_types is None:
        return {}
    if type(field_types) is not dict:
        raise TypeError('field_types must be a dict supplied by automatic detection')
    for name, kind in field_types.items():
        if type(name) is not str or name not in template['arguments']:
            raise ValueError('unsupported command field override: ' + str(name))
        if type(kind) is not str or kind not in SUPPORTED_TYPES:
            raise ValueError('unsupported experimental field type: ' + str(kind))
    if (template['command'] == 'laundering_put'
            and template['arguments']['slot']['bit_width'] is None
            and 'slot' not in field_types
            and field_types.get('entity_id') not in (None, 'string', 'bool')):
        raise ValueError('widened entity before canonical slot requires the runtime reference catalog')
    return dict(field_types)


def _plans(template, overrides):
    plans = {}
    for name, native in template['arguments'].items():
        if overrides.get(name) in ('int32', 'int64', 'uint32', 'uint64'):
            kind = overrides[name]
            width = 32 if kind.endswith('32') else 64
            unsigned = kind.startswith('u')
            plans[name] = {'kind': 'raw-int', 'type': kind, 'width': width,
                           'unsigned': unsigned, 'minimum': 0 if unsigned else -(1 << (width - 1)),
                           'maximum': (1 << (width if unsigned else width - 1)) - 1,
                           'encoding': 'experimental-' + kind + ('-raw-unsigned' if unsigned else '-raw-twos-complement')}
        elif overrides.get(name) in ('float32', 'float64', 'bool'):
            kind = overrides[name]
            plans[name] = {'kind': kind, 'type': kind, 'width': 1 if kind == 'bool' else int(kind[-2:]),
                           'encoding': 'experimental-bool1' if kind == 'bool' else 'experimental-' + kind + '-ieee754'}
        elif name in overrides:
            kind = overrides[name]
            width = 32 if kind == 'string32' else 9
            plans[name] = {'kind': 'string', 'type': kind, 'width': width,
                           'max_chars': None if kind == 'string32' else 64,
                           'max_bytes': 1048576 if kind == 'string32' else 256,
                           'encoding': f'experimental-utf8-length{width}-reserved-tail'}
        else:
            plans[name] = {'kind': 'bounded-int', 'type': native['type'],
                           'width': native['bit_width'], 'minimum': native['minimum'],
                           'maximum': native['maximum'], 'encoding': 'native-bounded-int'}
    return plans


def _read(body, template, overrides):
    cursor = _Reader(body)
    length, _ = cursor.bits(9)
    _, name_bytes = cursor.payload(length)
    arguments = {}
    for name, plan in _plans(template, overrides).items():
        width = plan['width'] if plan['width'] is not None else 31
        raw, segments = cursor.bits(width)
        extra = {}
        if plan['kind'] == 'string':
            if raw > plan['max_bytes']:
                raise _Malformed('string length exceeds its explicit UTF-8 byte limit')
            start, payload = cursor.payload(raw)
            try:
                value = payload.decode('utf-8', errors='strict')
                if plan['max_chars'] is not None and len(value.encode('utf-16-le')) // 2 > plan['max_chars']:
                    raise _Malformed('string exceeds 64 UTF-16 units')
            except UnicodeError as exc:
                raise _Malformed('invalid UTF-8 string') from exc
            extra = {'length_bits': width, 'byte_offset': start, 'byte_length': raw,
                     'max_chars': plan['max_chars'], 'max_bytes': plan['max_bytes'],
                     'length_segments': [dict(segment) for segment in segments]}
            if raw:
                segments += [{'bit_offset': start * 8, 'bit_width': raw * 8}]
            width += raw * 8
        elif plan['kind'] == 'bool':
            value = bool(raw)
        elif plan['kind'] in ('float32', 'float64'):
            value = struct.unpack('<f' if width == 32 else '<d', raw.to_bytes(width // 8, 'little'))[0]
            if not math.isfinite(value):
                raise _Malformed('non-finite experimental ' + plan['kind'])
            extra['raw_bits'] = format(raw, '0' + str(width // 4) + 'x')
        elif plan['kind'] == 'raw-int':
            value = raw - (1 << width) if not plan['unsigned'] and raw & (1 << (width - 1)) else raw
            extra.update(minimum=plan['minimum'], maximum=plan['maximum'])
        else:
            value = raw + plan['minimum']
            if plan['width'] is None:
                value = raw if raw in (0, 1) else None
                width = None
                extra['reason'] = 'runtime reference catalog width is unresolved; only index 0/1 is unambiguous'
            elif value > plan['maximum']:
                raise _Malformed('bounded integer exceeds native range')
            extra.update(minimum=plan['minimum'], maximum=plan['maximum'])
        arguments[name] = {'value': value, 'type': plan['type'],
            'native_type': template['arguments'][name]['type'], 'bit_offset': segments[0]['bit_offset'],
            'bit_width': width, 'bit_segments': segments, 'encoding': plan['encoding'],
            'editable': value is not None, 'complete': plan['width'] is not None, **extra}
    return arguments, cursor, name_bytes


def _write_field(writer, plan, value, name):
    if plan['kind'] == 'bool':
        if type(value) is not bool:
            raise TypeError(name + ' bool needs an actual boolean')
        writer.bits(int(value), 1)
        return
    if plan['kind'] in ('float32', 'float64'):
        if type(value) not in (int, float):
            raise TypeError(name + ' ' + plan['kind'] + ' needs a numeric value, not bool/text')
        try:
            numeric = float(value)
            if not math.isfinite(numeric):
                raise ValueError(name + ' ' + plan['kind'] + ' must be finite')
            payload = struct.pack('<f' if plan['width'] == 32 else '<d', numeric)
        except (OverflowError, struct.error) as exc:
            raise ValueError(name + ' ' + plan['kind'] + ' exceeds its finite range') from exc
        writer.bits(int.from_bytes(payload, 'little'), plan['width'])
        return
    if plan['kind'] == 'string':
        if type(value) is not str:
            raise TypeError(name + ' string override needs an actual string')
        try:
            payload = value.encode('utf-8', errors='strict')
            units = len(value.encode('utf-16-le', errors='strict')) // 2
        except UnicodeError as exc:
            raise ValueError(name + ' string is not valid UTF-8/UTF-16') from exc
        if plan['max_chars'] is not None and units > plan['max_chars']:
            raise ValueError(name + ' string exceeds 64 UTF-16 units/256 UTF-8 bytes')
        if len(payload) > plan['max_bytes']:
            raise ValueError(name + ' string exceeds its explicit UTF-8 byte limit')
        writer.bits(len(payload), plan['width'])
        writer.payload(payload)
        return
    if type(value) is not int:
        raise TypeError(name + ' must be an integer, not bool/float/string')
    if plan['width'] is None:
        if value not in (0, 1):
            raise ValueError(name + ' needs the runtime reference catalog')
        width = 31  # last field, all legal canonical widths agree on index 0/1
    else:
        if not plan['minimum'] <= value <= plan['maximum']:
            raise ValueError(name + ' is outside its native serializer range')
        width = plan['width']
    writer.bits(value & ((1 << width) - 1) if plan['kind'] == 'raw-int' else value - plan['minimum'], width)


def encode_typed_command(body: bytes, edits: dict, field_types: dict | None = None,
                         *, slot_count: int | None = None,
                         source_field_types: dict | None = None) -> bytes:
    """Rebuild canonical original fields with backend-selected type overrides.

    source_field_types is required when body is already experimentally encoded.
    Without it the source is canonical; field_types always describes the output.
    """
    template = _template(body, slot_count)
    if template is None:
        raise ValueError('unsupported or malformed laundering command')
    overrides = _types(field_types, template)
    source_overrides = _types(source_field_types, template)
    if type(edits) is not dict:
        raise TypeError('edits must be a dict keyed by command field names')
    if any(type(name) is not str or name not in template['arguments'] for name in edits):
        raise ValueError('unsupported command argument edits')
    if (not overrides and template['command'] == 'laundering_take_dirty'
            and type(edits.get('amount')) is int and edits['amount'] < 0):
        overrides['amount'] = 'int32'  # retain the pre-existing negative-amount path
    if not overrides and not source_overrides and decode_command(body, slot_count=slot_count) is not None:
        return encode_command(body, edits, slot_count=slot_count)
    try:
        arguments, source, name_bytes = _read(body, template, source_overrides)
    except _Malformed as exc:
        raise ValueError('unsupported or malformed source body') from exc
    if not edits and overrides == source_overrides:
        return body
    if any(argument['value'] is None for argument in arguments.values()):
        raise ValueError('unresolved original slot requires the runtime reference catalog before rebuilding')
    writer = _Writer(body[:5], source.padding())
    writer.bits(len(name_bytes), 9)
    writer.payload(name_bytes)
    for name, plan in _plans(template, overrides).items():
        _write_field(writer, plan, edits.get(name, arguments[name]['value']), name)
    return writer.finish() + body[source.end():]


def decode_typed_command(body: bytes, field_types: dict | None = None,
                         *, slot_count: int | None = None) -> dict | None:
    """Read the explicit interpretation, with the independent canonical result.

    complete never asserts canonical completeness for an experimental body;
    typed_complete reports whether this explicit interpretation was resolved.
    """
    template = _template(body, slot_count)
    if template is None:
        return None
    overrides = _types(field_types, template)
    canonical = decode_command(body, slot_count=slot_count)
    if not overrides and canonical is not None:
        return canonical
    try:
        arguments, cursor, _ = _read(body, template, overrides)
    except _Malformed:
        return None
    opaque = body[cursor.end():]
    result = {'command': template['command'], 'arguments': arguments,
        'experimental': bool(overrides), 'state': 'experimental' if overrides else 'partial',
        'complete': False, 'typed_complete': all(a['complete'] for a in arguments.values()),
        'field_types': overrides, 'canonical': canonical, 'reason': _REASON if overrides else 'opaque trailing bytes',
        'amount': dict(template['amount']), 'evidence': list(template['evidence'])}
    if 'amount' in arguments:
        result['amount'] = {'value': arguments['amount']['value'],
            'source': 'experimental_field_override' if 'amount' in overrides else 'command_argument',
            'reason': _REASON if 'amount' in overrides else template['amount']['reason']}
    if opaque:
        result['opaque_tail'] = {'byte_offset': cursor.end(), 'byte_length': len(opaque), 'hex': opaque.hex()}
    return result
