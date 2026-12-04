"""Pure offline message argument decoding/editing at the five-byte wrapper.

Wire rules are from the static listings, not C# object memory offsets.
This module has no I/O, transport, loader, runtime-process or network API.
"""
import copy
import math
import re
import struct


def read_type_name(body: bytes) -> str | None:
    """Read the max-64-UTF16-unit type string; never guess a push wrapper."""
    if not isinstance(body, bytes):
        raise TypeError('body must be bytes')
    if not 13 <= len(body) <= 1048576 or body[0] != 1:
        return None
    length = int.from_bytes(body[5:13], 'little') & 0x1ff
    if not 1 <= length <= 256 or len(body) < 13 + length:
        return None
    try:
        name = body[13:13 + length].decode('utf-8', errors='strict')
    except UnicodeDecodeError:
        return None
    if len(name.encode('utf-16-le')) // 2 > 64:
        return None
    return name


_STREAM_EVIDENCE = [
    'research/semantics/message-stream-native.txt: MessageEncoder.Encode 0x1837d31a0',
    'research/semantics/bit-stream-native.txt: WriteInternal 0x1837cfcb0; WriteBitsBufferToStreamBuffer 0x1837cf390',
    'research/message-catalog/stream/stream-extra-native.txt: bounded payloads, bool/float and final tail',
]


class _Malformed(ValueError):
    pass


class _Unresolved(ValueError):
    def __init__(self, reason, context_key=None):
        super().__init__(reason)
        self.context_key = context_key


class _Cursor:
    """Replay writer positions, not an ordinary contiguous bit reader.

    Overflow flushes the current lane, then starts at max(lane+8, payload
    end). Reaching exactly 64 bits does NOT flush until the next write.
    """
    def __init__(self, body):
        self.body = body
        self.lane = 5
        self.used = 9
        self.tail = 13 + (int.from_bytes(body[5:13], 'little') & 0x1ff)
        self.nodes = 0

    def bits(self, width):
        raw = 0
        shift = 0
        segments = []
        while width:
            if self.used == 64:
                self.lane = max(self.lane + 8, self.tail)
                self.tail = self.lane
                self.used = 0
            count = min(width, 64 - self.used)
            start = self.lane * 8 + self.used
            if start + count > len(self.body) * 8:
                raise _Malformed('truncated bit lane')
            lo, hi = start // 8, (start + count + 7) // 8
            value = int.from_bytes(self.body[lo:hi], 'little') >> (start % 8)
            raw |= (value & ((1 << count) - 1)) << shift
            segments.append({'bit_offset': start, 'bit_width': count})
            width -= count
            self.used += count
            shift += count
        return raw, segments

    def payload(self, length):
        start = max(self.tail, self.lane + 8)
        if length > 65536 or start + length > len(self.body):
            raise _Malformed('truncated or oversized payload')
        self.tail = start + length
        return start, self.body[start:self.tail]


def _nullable_inner(plan):
    """Only explicit native one-bit Data wrappers; never infer by value/type."""
    flag = plan.get('nullable', False)
    if type(flag) is not bool:
        raise _Unresolved('nullable flag must be an exact bool')
    if not flag:
        if (('presence_bits' in plan and (type(plan['presence_bits']) is not int or plan['presence_bits'] != 0))
                or plan.get('presence_true_means') is not None):
            raise _Unresolved('unwrapped field cannot declare a presence bit')
        return None
    if (plan.get('kind') not in ('string', 'bytes', 'reference')
            or type(plan.get('presence_bits')) is not int or plan['presence_bits'] != 1
            or plan.get('presence_true_means') != 'non-null'):
        raise _Unresolved('nullable Data wrapper requires string/bytes/reference and one non-null presence bit')
    return {key: value for key, value in plan.items()
            if key not in ('nullable', 'presence_bits', 'presence_true_means')}


def _reject_native_container(plan):
    """Count grammar is not a fallback for fixed-catalog maps or sets."""
    kind = plan.get('kind')
    if kind not in ('list', 'map', 'set'):
        return
    if kind == 'map' and (any(key in plan for key in
            ('mode', 'key_catalog', 'key_count', 'key_order', 'keys_on_wire', 'count_prefix_bits'))
            or plan.get('encoding') == 'fixed-reference-catalog-values'):
        raise _Unresolved('unsupported native fixed-catalog map grammar; keys/count are not transmitted')
    if kind == 'set' or any(key in plan for key in ('wire_form', 'unique')):
        raise _Unresolved('unsupported native set/container wire_form or uniqueness grammar')


def _integer_range(plan):
    lo, hi = plan.get('minimum'), plan.get('maximum')
    if (type(lo) is not int or type(hi) is not int or lo >= hi
            or lo < -(1 << 63) or hi > (1 << 64) - 1):
        raise _Unresolved('layout needs explicit integer minimum < maximum')
    bits = (hi - lo).bit_length()
    if not 1 <= bits <= 64 or type(plan.get('bits', bits)) is not int or plan.get('bits', bits) != bits:
        raise _Unresolved('layout bit width disagrees with bounded integer range')
    if 'bias' in plan and (type(plan['bias']) is not int or plan['bias'] != lo):
        raise _Unresolved('layout integer bias conflicts with native minimum')
    return lo, hi, bits


def _reference_key(plan):
    key = plan.get('context_key')
    if not isinstance(key, str) or not key:
        raise _Unresolved('reference layout needs the exact context_key')
    bits = plan.get('bits')
    if bits is not None and (type(bits) is not int or not 0 <= bits <= 31):
        raise _Unresolved('reference layout index width must be an exact int in 0..31 or unresolved')
    return key


def _reference_spec(plan, context):
    key = _reference_key(plan)
    runtime = context.get(key) if isinstance(context, dict) else None
    if (not isinstance(runtime, dict) or runtime.get('validated') is not True
            or not runtime.get('evidence')):
        raise _Unresolved('validated runtime reference catalog context is required: ' + key, key)
    if 'catalog_source' in plan:
        source = plan['catalog_source']
        if (not isinstance(source, str) or not source
                or runtime.get('catalog_source') != source):
            raise _Unresolved('validated runtime reference catalog source is required: ' + key, key)
    count, catalog = runtime.get('count'), runtime.get('catalog')
    if (type(count) is not int or not 1 <= count <= 0x7fffffff
            or (catalog is not None and (not isinstance(catalog, list) or len(catalog) != count))):
        raise _Unresolved('runtime reference count/catalog is invalid: ' + key, key)
    width = (count - 1).bit_length()
    if plan.get('bits') is not None and (type(plan['bits']) is not int or plan['bits'] != width):
        raise _Unresolved('runtime reference width conflicts with explicit layout: ' + key, key)
    return key, runtime, count, width, catalog


def _length_spec(plan):
    is_text = plan['kind'] == 'string'
    limit = plan.get('max_chars' if is_text else 'max_length')
    max_native = 0x1fffffff if is_text else 0x7fffffff
    if type(limit) is not int or not 1 <= limit <= max_native:
        raise _Unresolved('layout needs explicit native string/blob maximum length')
    max_bytes = limit * 4 if is_text else limit
    width = max_bytes.bit_length()
    if (plan.get('storage', 'reserved-tail') != 'reserved-tail'
            or (is_text and plan.get('encoding', 'utf-8') != 'utf-8')
            or ('length_bits' in plan and (type(plan['length_bits']) is not int or plan['length_bits'] != width))
            or ('max_bytes' in plan and plan['max_bytes'] != max_bytes)
            or (is_text and 'max_length' in plan and plan['max_length'] != limit)):
        raise _Unresolved('string/blob length, encoding or reserved-tail storage conflicts with native layout')
    return limit, max_bytes, width


def _grid_code(value, offset, step):
    vn, vd = value.as_integer_ratio()
    on, od = offset.as_integer_ratio()
    sn, sd = step.as_integer_ratio()
    code, remainder = divmod((vn * od - on * vd) * sd, vd * od * sn)
    if remainder:
        raise ValueError('quantized float edit is not on the exact validated grid')
    return code


def _grid_spec(plan):
    offset, step = plan.get('offset'), plan.get('step')
    if (plan.get('encoding') != 'linear-step' or plan.get('rounding') != 'exact'
            or type(offset) is not float or type(step) is not float
            or not math.isfinite(offset) or not math.isfinite(step) or step <= 0
            or not isinstance(plan.get('integer'), dict) or plan['integer'].get('kind') != 'bounded-int'):
        raise _Unresolved('quantized float needs an explicit validated grid and exact rounding')
    return offset, step


def _unvisited_shape(plan, context, nested, depth=0, budget=None):
    """Empty containers do not authenticate otherwise unvisited schemas."""
    budget = [0] if budget is None else budget
    budget[0] += 1
    if depth > 16 or budget[0] > 4096:
        raise _Unresolved('unvisited layout depth/node limit exceeded')
    if not isinstance(plan, dict):
        raise _Unresolved('unvisited element layout is missing')
    kind = plan.get('kind')
    _reject_native_container(plan)
    _nullable_inner(plan)
    if plan.get('complete') is False and kind != 'reference':
        raise _Unresolved('unvisited element layout is explicitly unresolved')
    if kind == 'bounded-int':
        _integer_range(plan)
    elif kind in ('bool', 'float32'):
        width = 1 if kind == 'bool' else 32
        if 'bits' in plan and (type(plan['bits']) is not int or plan['bits'] != width):
            raise _Unresolved('unvisited bool/float width conflicts with kind')
    elif kind in ('string', 'bytes'):
        _length_spec(plan)
    elif kind == 'quantized-float':
        _grid_spec(plan)
        _unvisited_shape(plan['integer'], context, nested, depth + 1, budget)
    elif kind == 'reference':
        _reference_spec(plan, context)
    elif kind == 'composite':
        if 'layout_key' in plan:
            key = plan['layout_key']
            resolved = nested.get(key) if isinstance(key, str) and isinstance(nested, dict) else None
            if not isinstance(resolved, dict):
                raise _Unresolved('unvisited nested layout is missing')
            plan = {**resolved, **{k: v for k, v in plan.items() if k != 'layout_key'}}
        order, fields = plan.get('order'), plan.get('fields')
        if (plan.get('order_verified') is not True or plan.get('complete') is not True
                or not isinstance(order, list) or not isinstance(fields, dict)
                or any(type(k) is not str for k in order) or len(order) != len(set(order)) or set(order) != set(fields)):
            raise _Unresolved('unvisited composite field order is not validated')
        for key in order:
            _unvisited_shape(fields[key], context, nested, depth + 1, budget)
    elif kind in ('list', 'map'):
        expected = 'count-items' if kind == 'list' else 'count-key-value'
        if plan.get('encoding') != expected:
            raise _Unresolved('unvisited container encoding is not validated')
        for key in (('count', 'element') if kind == 'list' else ('count', 'key', 'value')):
            _unvisited_shape(plan.get(key), context, nested, depth + 1, budget)
    else:
        # No semantic proof of opaque or unrecognised encodings from emptiness.
        raise _Unresolved('unvisited element encoding remains unresolved')


def _unknown(declared_type, reason, kind='opaque'):
    return {'kind': kind, 'type': 'opaque', 'declared_type': declared_type,
            'value': None, 'editable': False, 'complete': False,
            'bit_offset': None, 'bit_width': None, 'bit_segments': [],
            'reason': reason}


def _decode_field(cursor, plan, declared_type, context=None, nested=None, depth=0):
    if depth > 16:
        raise _Unresolved('wire layout exceeds maximum nesting depth 16')
    cursor.nodes += 1
    if cursor.nodes > 4096:
        raise _Malformed('wire field/node count exceeds safety limit')
    if not isinstance(plan, dict):
        raise _Unresolved('wire layout kind is not established or supported')
    kind = plan.get('kind')
    _reject_native_container(plan)
    inner_plan = _nullable_inner(plan)
    if plan.get('complete') is False and kind not in ('reference', 'opaque'):
        raise _Unresolved('field layout is explicitly unresolved: ' + str(plan.get('unresolved', [])))
    if inner_plan is not None:
        if kind in ('string', 'bytes'):
            _length_spec(inner_plan)
        else:
            _reference_key(inner_plan)
        present, presence = cursor.bits(1)
        if not present:
            return {'kind': kind, 'type': kind, 'declared_type': declared_type,
                    'value': None, 'nullable': True, 'present': False, 'inner': None,
                    'presence_segments': presence, 'bit_segments': presence,
                    'bit_offset': presence[0]['bit_offset'], 'bit_width': 1,
                    'editable': True, 'complete': True, 'reason': None,
                    **({'context_key': plan['context_key']} if kind == 'reference' else {})}
        inner = _decode_field(cursor, inner_plan, declared_type, context, nested, depth + 1)
        return {**inner, 'nullable': True, 'present': True, 'inner': inner,
                'presence_segments': presence, 'bit_segments': presence + inner['bit_segments'],
                'bit_offset': presence[0]['bit_offset'], 'bit_width': 1 + inner['bit_width']}
    if kind in ('composite', 'list', 'map'):
        return _decode_compound(cursor, plan, declared_type, context, nested or {}, depth)
    extra = {}
    if kind == 'opaque':
        width = plan.get('bits')
        if plan.get('extent_verified') is not True or type(width) is not int or not 0 <= width <= 64:
            raise _Unresolved('opaque field needs a separately verified bit extent to advance')
        raw, segments = cursor.bits(width)
        value, logical = None, 'opaque'
        extra = {'complete': False, 'editable': False,
                 'raw_bits': format(raw, 'x'), 'reason': 'wire extent known; opaque value remains unresolved'}
    elif kind == 'quantized-float':
        offset, step = _grid_spec(plan)
        integer = _decode_field(cursor, plan['integer'], None, context, nested, depth + 1)
        value = offset + integer['value'] * step
        if not math.isfinite(value):
            raise _Unresolved('quantized grid produces a non-finite number')
        width, segments, logical = integer['bit_width'], integer['bit_segments'], 'float'
        extra = {'integer': integer, 'offset': offset, 'step': step, 'rounding': 'exact'}
        try:
            exact = _grid_code(value, offset, step) == integer['value']
        except ValueError:
            exact = False
        if not exact:
            extra.update(value=None, complete=False, editable=False, raw_integer=integer['value'],
                         reason='quantized wire integer cannot be represented by an exact JSON float grid value')
    elif kind == 'bounded-int':
        lo, hi, width = _integer_range(plan)
        raw, segments = cursor.bits(width)
        if raw > hi - lo:
            raise _Malformed('integer code exceeds native maximum')
        value = raw + lo
        logical = 'int32' if -(1 << 31) <= lo <= hi < (1 << 31) else 'int64'
        if plan.get('scalar_type') in ('long', 'int64', 'ulong', 'uint64'):
            logical = 'int64'
        extra = {'minimum': lo, 'maximum': hi}
    elif kind == 'reference':
        key, runtime, count, width, catalog = _reference_spec(plan, context)
        value, segments = cursor.bits(width)
        if value >= count:
            raise _Malformed('reference index exceeds runtime catalog')
        logical = 'reference'
        extra = {'context_key': key, 'minimum': 0, 'maximum': count - 1,
                 'reference_index': value, 'runtime_count': count,
                 'context_evidence': list(runtime['evidence'])}
        if 'catalog_source' in plan:
            extra['catalog_source'] = plan['catalog_source']
        if catalog is not None:
            extra['reference_label'] = catalog[value]
    elif kind in ('bool', 'float32'):
        width = 1 if kind == 'bool' else 32
        if 'bits' in plan and (type(plan['bits']) is not int or plan['bits'] != width):
            raise _Unresolved('bool/float bit width conflicts with wire kind')
        raw, segments = cursor.bits(width)
        value = bool(raw) if kind == 'bool' else struct.unpack('<f', raw.to_bytes(4, 'little'))[0]
        logical = 'bool' if kind == 'bool' else 'float'
        if kind == 'float32' and not math.isfinite(value):
            extra = {'complete': False, 'editable': False, 'value': None,
                     'raw_bits': f'{raw:08x}', 'reason': 'non-finite float preserved as raw bits, not JSON number'}
    elif kind in ('string', 'bytes'):
        is_text = kind == 'string'
        limit, max_bytes, width = _length_spec(plan)
        length, segments = cursor.bits(width)
        if length > max_bytes:
            raise _Malformed('string/blob length exceeds native maximum')
        offset, payload = cursor.payload(length)
        if is_text:
            try:
                value = payload.decode('utf-8', errors='strict')
            except UnicodeDecodeError as exc:
                raise _Malformed('invalid UTF-8 payload') from exc
            if len(value.encode('utf-16-le')) // 2 > limit:
                raise _Malformed('UTF-16 character count exceeds native maximum')
        else:
            value = payload.hex()
        logical = kind
        extra = {'byte_offset': offset, 'byte_length': length,
                 'length_segments': [dict(segment) for segment in segments],
                 'max_chars' if is_text else 'max_length': limit,
                 'length_bits': width, 'variable_length_editable': False}
        if length:
            segments += [{'bit_offset': offset * 8, 'bit_width': length * 8}]
        width += length * 8
    else:
        raise _Unresolved('wire layout kind is not established or supported')
    return {'kind': kind, 'type': logical,
            'declared_type': declared_type, 'value': value, 'bit_width': width,
            'bit_offset': segments[0]['bit_offset'] if segments else None, 'bit_segments': segments,
            'editable': True, 'complete': True, 'reason': None, **extra}


def _decode_compound(cursor, plan, declared_type, context, nested, depth):
    kind = plan['kind']
    if 'layout_key' in plan:
        resolved = nested.get(plan['layout_key'])
        if not isinstance(resolved, dict) or resolved.get('kind', kind) != kind:
            raise _Unresolved('validated nested layout is missing: ' + str(plan['layout_key']))
        plan = {**resolved, **{k: v for k, v in plan.items() if k != 'layout_key'}}
    _reject_native_container(plan)
    children = []
    extra = {}
    if kind == 'composite':
        order, plans = plan.get('order'), plan.get('fields')
        if (plan.get('order_verified') is not True or plan.get('complete') is not True
                or not isinstance(order, list) or not isinstance(plans, dict)
                or any(type(k) is not str for k in order) or len(order) != len(set(order))
                or set(order) != set(plans)):
            raise _Unresolved('nested composite needs validated complete field order/layout')
        fields = {}
        for name in order:
            child_plan = plans[name]
            fields[name] = _decode_field(cursor, child_plan, (child_plan or {}).get('declared_type'), context, nested, depth + 1)
            children.append(fields[name])
        value = {name: field['value'] for name, field in fields.items()}
        extra['fields'] = fields
    else:
        expected = 'count-items' if kind == 'list' else 'count-key-value'
        count_plan = plan.get('count')
        if plan.get('encoding') != expected or not isinstance(count_plan, dict) or count_plan.get('kind') != 'bounded-int':
            raise _Unresolved('list/map needs explicit validated count encoding and element order')
        members = ('element',) if kind == 'list' else ('key', 'value')
        if any(not isinstance(plan.get(key), dict) or not plan[key].get('kind') for key in members):
            raise _Unresolved('list/map element layouts are not established')
        count_field = _decode_field(cursor, count_plan, None, context, nested, depth + 1)
        count = count_field['value']
        if not 0 <= count <= 1024:
            raise _Malformed('list/map count exceeds safety limit 1024')
        if count == 0:
            for key in members:
                _unvisited_shape(plan[key], context, nested, depth + 1)
        children.append(count_field)
        extra.update(count=count, count_field=count_field, variable_length_editable=False)
        if kind == 'list':
            elements = [_decode_field(cursor, plan.get('element'), (plan.get('element') or {}).get('declared_type'),
                                      context, nested, depth + 1) for _ in range(count)]
            children += elements
            value = [element['value'] for element in elements]
            extra['elements'] = elements
        else:
            entries = []
            for _ in range(count):
                key = _decode_field(cursor, plan.get('key'), (plan.get('key') or {}).get('declared_type'), context, nested, depth + 1)
                item = _decode_field(cursor, plan.get('value'), (plan.get('value') or {}).get('declared_type'), context, nested, depth + 1)
                entries.append({'key': key, 'value': item})
                children += [key, item]
            value = [{'key': entry['key']['value'], 'value': entry['value']['value']} for entry in entries]
            if any(entry['key'] == earlier['key'] for i, entry in enumerate(value) for earlier in value[:i]):
                raise _Malformed('duplicate map key')
            extra['entries'] = entries
    complete = all(child['complete'] for child in children)
    segments = [dict(segment) for child in children for segment in child['bit_segments']]
    return {'kind': kind, 'type': kind, 'declared_type': declared_type, 'value': value,
            'complete': complete, 'editable': complete, 'bit_segments': segments,
            'bit_offset': segments[0]['bit_offset'] if segments else None,
            'bit_width': sum(segment['bit_width'] for segment in segments),
            'reason': None if complete else 'nested field remains unresolved', **extra}


def _layout_for(definition, layout):
    if not isinstance(layout, dict):
        return None
    if 'classes' in layout:
        if type(layout.get('schema_version')) is not int or layout['schema_version'] != 1 or not isinstance(layout['classes'], dict):
            return None
        identity = '.'.join(filter(None, [definition.get('namespace'), definition.get('class')]))
        return layout.get('classes', {}).get(identity)
    return layout


def decode_catalog_command(body, definition, layout=None, context=None):
    """Return typed original-field arguments, or None for a malformed frame.

    A catalog declaration is not a wire layout. Only explicit caller-validated
    native (or labelled synthetic) order/range descriptors enable decoding.
    Unknown-width fields stop the cursor; later offsets are never guessed.
    """
    command = read_type_name(body)
    if command is None:
        return None
    if not isinstance(definition, dict):
        raise TypeError('definition must be a catalog dict')
    if definition.get('type_string') != command:
        return None
    source_fields = definition.get('fields')
    if (not isinstance(source_fields, list) or len(source_fields) > 512
            or any(not isinstance(f, dict) or type(f.get('name')) is not str for f in source_fields)):
        raise ValueError('definition needs a bounded list of original named fields')
    declared = {f['name']: f.get('type') for f in source_fields}
    if len(declared) != len(source_fields):
        raise ValueError('definition has duplicate original field names')
    result = {'command': command, 'arguments': {}, 'complete': False,
              'state': 'unresolved', 'reason': None, 'requires_context': [],
              'unresolved': [], 'evidence': list(_STREAM_EVIDENCE)}
    selected = _layout_for(definition, layout)
    reason = 'validated native wire layout/name/order is required'
    trusted = (isinstance(selected, dict) and selected.get('name_verified') is True
               and selected.get('order_verified') is True and bool(selected.get('evidence'))
               and selected.get('type_string') == command
               and selected.get('tdi') == definition.get('tdi'))
    order = selected.get('order') if trusted else None
    plans = selected.get('fields') if trusted else None
    trusted = (trusted and isinstance(order, list) and isinstance(plans, dict)
               and all(isinstance(k, str) and k in declared for k in order)
               and len(order) == len(set(order)))
    if not trusted:
        for name, declared_type in declared.items():
            result['arguments'][name] = _unknown(declared_type, reason)
        result['reason'] = reason
        result['unresolved'] = [{'field': name, 'reason': reason} for name in declared]
        return result
    result['evidence'] += list(selected['evidence'])
    result['synthetic'] = selected.get('synthetic') is True
    cursor = _Cursor(body)
    nested = layout.get('nested', {}) if isinstance(layout, dict) else {}
    blocked = None
    for name in order:
        plan = plans.get(name)
        try:
            if blocked:
                raise _Unresolved('offset blocked by earlier unresolved field: ' + blocked)
            result['arguments'][name] = _decode_field(cursor, plan, declared[name], context, nested)
            if not result['arguments'][name]['complete']:
                result['unresolved'].append({'field': name, 'reason': result['arguments'][name]['reason']})
        except _Malformed:
            return None
        except _Unresolved as exc:
            blocked = blocked or name
            result['arguments'][name] = _unknown(declared[name], str(exc), plan.get('kind', 'opaque') if isinstance(plan, dict) else 'opaque')
            if isinstance(plan, dict) and plan.get('kind') == 'reference':
                key = plan.get('context_key')
                result['arguments'][name].update(type='reference', context_key=key,
                                                requires_context=[key] if isinstance(key, str) else [])
            result['unresolved'].append({'field': name, 'reason': str(exc)})
            if exc.context_key and exc.context_key not in result['requires_context']:
                result['requires_context'].append(exc.context_key)
    for name in declared.keys() - result['arguments'].keys():
        reason = 'field is absent from verified wire order'
        result['arguments'][name] = _unknown(declared[name], reason)
        result['unresolved'].append({'field': name, 'reason': reason})
    result['unresolved'] += list(selected.get('unresolved', []))
    if blocked is None:
        end = max(cursor.tail, cursor.lane + (cursor.used + 7) // 8)
        if end < len(body):
            result['opaque_tail'] = {'byte_offset': end, 'byte_length': len(body) - end, 'hex': body[end:].hex()}
            result['unresolved'].append({'field': None, 'reason': 'trailing opaque bytes are not covered by the verified layout'})
    result['complete'] = selected.get('complete') is True and not result['unresolved']
    result['state'] = 'complete' if result['complete'] else 'partial'
    result['reason'] = None if result['complete'] else 'wire layout/context remains incomplete'
    return copy.deepcopy(result)


def _patch_bits(output, segments, raw):
    for segment in segments:
        start, width = segment['bit_offset'], segment['bit_width']
        lo, hi = start // 8, (start + width + 7) // 8
        shift = start % 8
        mask = ((1 << width) - 1) << shift
        old = int.from_bytes(output[lo:hi], 'little')
        output[lo:hi] = ((old & ~mask) | ((raw & ((1 << width) - 1)) << shift)).to_bytes(hi - lo, 'little')
        raw >>= width


def _edit_field(output, field, value):
    if not field['editable']:
        raise ValueError('field needs validated layout/context: ' + field['reason'])
    if field.get('nullable') is True:
        if (value is not None) != field['present']:
            raise ValueError('nullable presence change requires explicit full-value rebuilding')
        if field['present']:
            _edit_field(output, field['inner'], value)
        return
    kind = field['kind']
    if kind == 'composite':
        if type(value) is not dict:
            raise TypeError('composite edit must be a dict keyed by original nested fields')
        if any(type(k) is not str or k not in field['fields'] for k in value):
            raise ValueError('unsupported nested composite field')
        for key, child in value.items():
            _edit_field(output, field['fields'][key], child)
        return
    if kind in ('list', 'map'):
        if type(value) is not list:
            raise TypeError('list/map edit must be a JSON array; maps use key/value entry objects')
        if len(value) != field['count']:
            raise ValueError('variable-length list/map rebuilding is not supported')
        if kind == 'list':
            for element, child in zip(field['elements'], value):
                _edit_field(output, element, child)
        else:
            if any(type(entry) is not dict or set(entry) != {'key', 'value'} for entry in value):
                raise ValueError('map edits require key/value entry objects')
            if any(entry['key'] == earlier['key'] for i, entry in enumerate(value) for earlier in value[:i]):
                raise ValueError('duplicate edited map key')
            for fields, entry in zip(field['entries'], value):
                _edit_field(output, fields['key'], entry['key'])
                _edit_field(output, fields['value'], entry['value'])
        return
    if kind == 'quantized-float':
        if type(value) is not float:
            raise TypeError('quantized float edit must be a float, not int/bool/string')
        if not math.isfinite(value):
            raise ValueError('quantized float edit must be finite')
        code = _grid_code(value, field['offset'], field['step'])
        _edit_field(output, field['integer'], code)
        return
    if kind in ('bounded-int', 'reference'):
        if type(value) is not int:
            raise TypeError('bounded integer edit must be an exact int, not bool/float/string')
        if not field['minimum'] <= value <= field['maximum']:
            raise ValueError('integer edit outside native serializer range')
        raw = value - field['minimum']
    elif kind == 'bool':
        if type(value) is not bool:
            raise TypeError('bool edit must be bool')
        raw = int(value)
    elif kind == 'float32':
        if type(value) is not float:
            raise TypeError('float32 edit must be float, not int/bool/string')
        if not math.isfinite(value):
            raise ValueError('float32 edit must be finite')
        try:
            raw = int.from_bytes(struct.pack('<f', value), 'little')
        except (OverflowError, struct.error) as exc:
            raise ValueError('float32 edit outside finite range') from exc
    elif kind in ('string', 'bytes'):
        if type(value) is not str:
            raise TypeError('text edits require string; bytes edits require hexadecimal string')
        if kind == 'string':
            try:
                payload = value.encode('utf-8', errors='strict')
                characters = len(value.encode('utf-16-le', errors='strict')) // 2
            except UnicodeEncodeError as exc:
                raise ValueError('string edit is not valid UTF-8/UTF-16') from exc
            if characters > field['max_chars']:
                raise ValueError('string edit exceeds native character bound')
        else:
            if len(value) % 2 or re.fullmatch('[0-9a-fA-F]*', value) is None:
                raise ValueError('bytes edit must be an even-length hexadecimal string without whitespace')
            payload = bytes.fromhex(value)
        if len(payload) != field['byte_length']:
            raise ValueError('variable-length string/blob rebuilding is not supported; retain encoded byte length')
        start = field['byte_offset']
        output[start:start + len(payload)] = payload
        return
    _patch_bits(output, field['bit_segments'], raw)


def encode_catalog_command(body, edits, definition, layout=None, context=None):
    """Patch only proven argument bits; preserve wrapper/name/padding verbatim."""
    if type(edits) is not dict:
        raise TypeError('edits must be a dict keyed by original field names')
    decoded = decode_catalog_command(body, definition, layout, context)
    if decoded is None:
        raise ValueError('unsupported or malformed message body')
    if any(type(key) is not str or key not in decoded['arguments'] for key in edits):
        raise ValueError('unsupported command argument edit')
    if not edits:
        return body
    output = bytearray(body)
    for name, value in edits.items():
        _edit_field(output, decoded['arguments'][name], value)
    return bytes(output)


class _Builder:
    """The proven lane writer, used only by explicit full-value rebuilding."""
    def __init__(self, original):
        length = int.from_bytes(original[5:13], 'little') & 0x1ff
        self.output = bytearray(original[:5] + b'\0' * 8 + original[13:13 + length])
        self.lane, self.used, self.tail, self.nodes = 5, 9, 13 + length, 0
        _patch_bits(self.output, [{'bit_offset': 40, 'bit_width': 9}], length)

    def ensure(self, end):
        if end > 1048576:
            raise ValueError('rebuilt body exceeds safety limit')
        if end > len(self.output):
            self.output.extend(b'\0' * (end - len(self.output)))

    def bits(self, raw, width):
        while width:
            if self.used == 64:
                self.lane = max(self.lane + 8, self.tail)
                self.tail = self.lane
                self.used = 0
            count = min(width, 64 - self.used)
            start = self.lane * 8 + self.used
            self.ensure((start + count + 7) // 8)
            _patch_bits(self.output, [{'bit_offset': start, 'bit_width': count}], raw)
            raw >>= count
            width -= count
            self.used += count

    def payload(self, payload):
        if len(payload) > 65536:
            raise ValueError('rebuilt payload exceeds safety limit')
        start = max(self.tail, self.lane + 8)
        self.tail = start + len(payload)
        self.ensure(self.tail)
        self.output[start:self.tail] = payload

    def finish(self):
        return bytes(self.output[:max(self.tail, self.lane + (self.used + 7) // 8)])


def _override_plan(spec):
    """Explicit experimental labels are not native declaration inference."""
    if isinstance(spec, dict):
        return copy.deepcopy(spec)
    aliases = {
        'string': {'kind': 'string', 'max_bytes': 256, 'length_bits': 9, 'encoding': 'utf-8'},
        'bytes': {'kind': 'bytes', 'max_length': 256},
        'int32': {'kind': 'raw-int', 'bits': 32, 'signed': True},
        'int64': {'kind': 'raw-int', 'bits': 64, 'signed': True},
        'bool': {'kind': 'bool'}, 'float': {'kind': 'float32'}, 'float32': {'kind': 'float32'},
    }
    if type(spec) is not str or spec not in aliases:
        raise ValueError('unsupported explicit field type override')
    return aliases[spec]


def _write_value(writer, plan, value, context, nested, depth=0, override=False):
    if depth > 16 or writer.nodes >= 4096:
        raise ValueError('rebuild exceeds depth/node safety limit')
    writer.nodes += 1
    if not isinstance(plan, dict):
        raise ValueError('rebuild requires an explicit field layout')
    kind = plan.get('kind')
    _reject_native_container(plan)
    inner_plan = _nullable_inner(plan)
    if not override and plan.get('complete') is False and kind != 'reference':
        raise ValueError('rebuild cannot promote explicitly unresolved layout to native proof')
    if inner_plan is not None:
        if kind in ('string', 'bytes'):
            _length_spec(inner_plan)
        else:
            _reference_key(inner_plan)
        writer.bits(int(value is not None), 1)
        if value is not None:
            _write_value(writer, inner_plan, value, context, nested, depth + 1, override)
        return
    if kind == 'composite':
        if 'layout_key' in plan:
            key = plan['layout_key']
            resolved = nested.get(key) if isinstance(key, str) and isinstance(nested, dict) else None
            if not isinstance(resolved, dict):
                raise ValueError('rebuild needs validated nested layout')
            plan = {**resolved, **{k: v for k, v in plan.items() if k != 'layout_key'}}
        order, fields = plan.get('order'), plan.get('fields')
        if (plan.get('order_verified') is not True or plan.get('complete') is not True
                or not isinstance(order, list) or not isinstance(fields, dict)
                or any(type(k) is not str for k in order) or len(order) != len(set(order))
                or set(order) != set(fields)):
            raise ValueError('rebuild needs complete validated composite field order')
        if type(value) is not dict or set(value) != set(order):
            raise ValueError('composite rebuild requires every original nested field')
        for key in order:
            _write_value(writer, fields[key], value[key], context, nested, depth + 1, override)
    elif kind in ('list', 'map'):
        expected = 'count-items' if kind == 'list' else 'count-key-value'
        count_plan = plan.get('count')
        if plan.get('encoding') != expected or not isinstance(count_plan, dict) or count_plan.get('kind') != 'bounded-int':
            raise ValueError('rebuild needs explicit container count/item encoding')
        if type(value) is not list:
            raise TypeError('container rebuild requires a JSON list; map items are key/value objects')
        if len(value) > 1024:
            raise ValueError('container rebuild exceeds count limit')
        _write_value(writer, count_plan, len(value), context, nested, depth + 1, override)
        if not value:
            for key in (('element',) if kind == 'list' else ('key', 'value')):
                _unvisited_shape(plan.get(key), context, nested, depth + 1)
        if kind == 'list':
            for item in value:
                _write_value(writer, plan.get('element'), item, context, nested, depth + 1, override)
        else:
            if any(type(entry) is not dict or set(entry) != {'key', 'value'} for entry in value):
                raise ValueError('map rebuild requires key/value entry objects')
            if any(entry['key'] == earlier['key'] for i, entry in enumerate(value) for earlier in value[:i]):
                raise ValueError('duplicate rebuilt map key')
            for entry in value:
                _write_value(writer, plan.get('key'), entry['key'], context, nested, depth + 1, override)
                _write_value(writer, plan.get('value'), entry['value'], context, nested, depth + 1, override)
    elif kind == 'bounded-int':
        lo, hi, width = _integer_range(plan)
        if type(value) is not int:
            raise TypeError('bounded integer rebuild value must be exact int')
        if not lo <= value <= hi:
            raise ValueError('bounded integer rebuild value outside native range')
        writer.bits(value - lo, width)
    elif kind == 'raw-int' and override:
        width, signed = plan.get('bits'), plan.get('signed')
        if type(width) is not int or not 1 <= width <= 64 or type(signed) is not bool:
            raise ValueError('raw-int override requires explicit bits and signed flag')
        if type(value) is not int:
            raise TypeError('raw-int override value must be exact int')
        lo = -(1 << (width - 1)) if signed else 0
        hi = (1 << (width - 1)) - 1 if signed else (1 << width) - 1
        if not lo <= value <= hi:
            raise ValueError('raw-int override value outside explicit width')
        writer.bits(value & ((1 << width) - 1), width)
    elif kind == 'bool':
        if type(value) is not bool or ('bits' in plan and (type(plan['bits']) is not int or plan['bits'] != 1)):
            raise TypeError('bool rebuild requires bool and a one-bit layout')
        writer.bits(int(value), 1)
    elif kind == 'float32':
        if type(value) is not float:
            raise TypeError('float32 rebuild requires float')
        if not math.isfinite(value):
            raise ValueError('float32 rebuild requires finite value')
        if 'bits' in plan and (type(plan['bits']) is not int or plan['bits'] != 32):
            raise ValueError('float32 rebuild requires 32-bit layout')
        try:
            raw = int.from_bytes(struct.pack('<f', value), 'little')
        except (OverflowError, struct.error) as exc:
            raise ValueError('float32 rebuild is outside finite range') from exc
        writer.bits(raw, 32)
    elif kind == 'quantized-float':
        offset, step = _grid_spec(plan)
        if type(value) is not float or not math.isfinite(value):
            raise TypeError('quantized rebuild value must be a finite float')
        _write_value(writer, plan['integer'], _grid_code(value, offset, step), context, nested, depth + 1, override)
    elif kind == 'reference':
        _, _, count, width, _ = _reference_spec(plan, context)
        if type(value) is not int:
            raise TypeError('reference rebuild value must be exact integer index')
        if not 0 <= value < count:
            raise ValueError('reference rebuild value outside validated runtime catalog')
        writer.bits(value, width)
    elif kind in ('string', 'bytes'):
        if type(value) is not str:
            raise TypeError('string/bytes rebuild values must be text/hex strings')
        if len(value) > 131072:
            raise ValueError('string/bytes rebuild value exceeds safety limit')
        if kind == 'string':
            try:
                payload = value.encode('utf-8', errors='strict')
                units = len(value.encode('utf-16-le', errors='strict')) // 2
            except UnicodeEncodeError as exc:
                raise ValueError('rebuild string is not valid UTF-8/UTF-16') from exc
            if override and 'max_chars' not in plan:
                maximum = plan.get('max_bytes')
                if type(maximum) is not int or not 1 <= maximum <= 65536:
                    raise ValueError('string override needs explicit maximum UTF-8 byte length')
                width = maximum.bit_length()
                if (plan.get('encoding', 'utf-8') != 'utf-8' or plan.get('storage', 'reserved-tail') != 'reserved-tail'
                        or type(plan.get('length_bits', width)) is not int or plan.get('length_bits', width) != width):
                    raise ValueError('string override encoding/prefix disagrees with byte bound')
            else:
                limit, maximum, width = _length_spec(plan)
                if units > limit:
                    raise ValueError('rebuild string exceeds native character bound')
        else:
            if len(value) % 2 or re.fullmatch('[0-9a-fA-F]*', value) is None:
                raise ValueError('rebuild bytes require even-length hex without whitespace')
            payload = bytes.fromhex(value)
            _, maximum, width = _length_spec(plan)
        if len(payload) > maximum:
            raise ValueError('rebuild payload exceeds explicit length bound')
        writer.bits(len(payload), width)
        writer.payload(payload)
    else:
        raise ValueError('rebuild field kind is not established or supported')


def encode_catalog_values(body, definition, layout, values, field_types=None, context=None):
    """Explicit full-value rebuild, with optional intentional field-type overrides.

    Decode ORIGINAL bytes only under their canonical layout. Then serialize
    supplied full values under the selected output layouts. Never interpret
    the original bytes under a wrong-type profile. This is an offline builder,
    not permission to arm/send and not a claim of server acceptance.

    Overrides are descriptors or explicit labels: string (max 256 UTF-8 bytes,
    nine-bit prefix), bytes (max 256), int32/int64 (raw two's-complement), bool,
    float/float32. No type is inferred from the original C# declaration.
    The original five-byte wrapper and command-name bytes are copied exactly.
    Rebuilding may change body length, field positions and lane padding.
    """
    if type(values) is not dict or (field_types is not None and type(field_types) is not dict):
        raise TypeError('values and optional field_types must be dictionaries')
    decoded = decode_catalog_command(body, definition, layout, context)
    if decoded is None or decoded['state'] == 'unresolved' or decoded.get('opaque_tail'):
        raise ValueError('rebuild requires canonical body and verified name/field order without opaque trailing bytes')
    if decoded.get('requires_context'):
        raise ValueError('rebuild requires canonical reference context and source before selecting output profiles')
    selected = _layout_for(definition, layout)
    order = selected['order']
    if set(values) != set(order) or set(order) != set(decoded['arguments']) or any(type(k) is not str for k in values):
        raise ValueError('rebuild values must include every original field exactly once')
    overrides = {} if field_types is None else field_types
    if any(type(k) is not str or k not in values for k in overrides):
        raise ValueError('unsupported field type override target')
    if not overrides:
        try:
            return encode_catalog_command(body, values, definition, layout, context)
        except ValueError:
            # The explicit rebuild path may resize otherwise valid strings or
            # containers. The writer still independently enforces every type,
            # native range and supplied runtime profile; no coercion fallback.
            pass
    writer = _Builder(body)
    nested = layout.get('nested', {}) if isinstance(layout, dict) else {}
    for name in order:
        override = name in overrides
        plan = _override_plan(overrides[name]) if override else selected['fields'].get(name)
        _write_value(writer, plan, values[name], context, nested, override=override)
    return writer.finish()
