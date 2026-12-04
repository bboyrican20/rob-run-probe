"""Offline laundering-command semantics recovered from read-only IL2CPP analysis.

Inputs are complete application bodies (including their existing five-byte
request wrapper), NOT UDP/ENet datagrams. This module never performs I/O.
Evidence and scope: research/semantics/README.md.
"""

_ENTITY_BITS = 20
_ENTITY_OFFSET = 49
_AMOUNT_BITS = 31
_AMOUNT_OFFSET = 69
_TAKE = b'laundering_take_dirty'
_EVIDENCE = (
    'research/semantics/request-layout-native.txt: NetworkProtocol.EncodeRequest at 0x18382f420',
    'research/semantics/message-stream-native.txt: MessageEncoder.Encode at 0x1837d31a0',
    'research/semantics/int-serializer-native.txt: BattleEntityIdData(-1,0xffffe); IntData(0,0x7fffffff)',
    'research/semantics/bit-stream-native.txt: bounded WriteInt and LSB-first WriteInternal',
    'research/semantics/bit-size-proof.json: BitSize(256)=9, BitSize(0xfffff)=20',
)


def _argument(value, type_name, offset, width, minimum, maximum):
    return {'value': value, 'type': type_name, 'bit_offset': offset,
            'bit_width': width, 'minimum': minimum, 'maximum': maximum,
            'editable': True}


# ---------------------------------------------------------------------------
# inventory_move
#
# 87-bit argument stream, proven by byte-exact round-trip against 271 corpus bodies
# and two live moves, and cross-checked against the lane writer's 9-bit name-length
# guard (55 in lane0, 32 in the overflow, hence the 4 trailing bytes of every
# 31-byte body).
#
# Offsets here are lane-relative; the codec's public `bit_offset` is 40 + offset so
# it matches the laundering constants above.
_INVENTORY = b'inventory_move'
_INVENTORY_FIELDS = (
    # name,            lane_offset, width, minimum, maximum
    ('fromEntityId',        9, 20, -1, 0xffffe),
    ('fromSourcePresent',  29,  1,  0, 1),
    ('fromSource',         30,  2,  0, 3),
    ('fromInventorySlot',  32,  8,  0, 255),
    ('fromEquipSlot',      40,  3,  0, 7),
    ('fromPocketSlot',     43,  4,  0, 15),
    ('count',              47, 11,  0, 2047),
    ('toSourcePresent',    58,  1,  0, 1),
    ('toSource',           59,  2,  0, 3),
    ('toInventorySlot',    61,  8,  0, 255),
    ('toEquipSlot',        69,  3,  0, 7),
    ('toPocketSlot',       72,  4,  0, 15),
    ('toEntityId',         76, 20, -1, 0xffffe),
)
_INVENTORY_BITS = 96  # 9 name-length + 87 arguments


def _inventory_parts(body: bytes) -> tuple[int, bytes, bytes] | None:
    """Split into (lane+overflow value, name bytes, tail bytes).

    The name length lives in lane bits 0..8 — reading `body[13:]` instead would
    swallow the 4 overflow bytes and misreport the name as 18 characters.
    """
    if len(body) < 13 or body[0] != 1:
        return None
    lane = int.from_bytes(body[5:13], 'little')
    name_len = lane & 0x1FF
    if not 1 <= name_len <= 64 or 13 + name_len > len(body):
        return None
    name = body[13:13 + name_len]
    tail = body[13 + name_len:]
    return lane | (int.from_bytes(tail, 'little') << 64) if tail else lane, name, tail


def _inventory_value(body: bytes) -> int:
    parts = _inventory_parts(body)
    return parts[0] if parts else 0


def _inventory_body(body: bytes, value: int) -> bytes:
    parts = _inventory_parts(body)
    if parts is None:
        raise ValueError('malformed inventory_move body')
    _, name, _ = parts
    lane = (value & ((1 << 64) - 1)).to_bytes(8, 'little')
    tail_bits = max(0, _INVENTORY_BITS - 64)
    tail_bytes = (tail_bits + 7) // 8
    tail = ((value >> 64) & ((1 << tail_bits) - 1)).to_bytes(tail_bytes, 'little') if tail_bytes else b''
    return body[:5] + lane + name + tail


def _decode_inventory(body: bytes) -> dict | None:
    parts = _inventory_parts(body)
    if parts is None:
        return None
    value, name, _ = parts
    if name != _INVENTORY:
        return None
    arguments = {}
    for name, offset, width, minimum, maximum in _INVENTORY_FIELDS:
        raw = (value >> offset) & ((1 << width) - 1)
        arguments[name] = _argument(raw + minimum, 'int32', 40 + offset, width, minimum, maximum)
    return {
        'command': _INVENTORY.decode('ascii'),
        'arguments': arguments,
        # Live-verified 2026-11-13 against the game UI: the server transfers the
        # value at the fromPocketSlot POSITION (fp=4 moved 4; fp=8 moved 8; four
        # moves of 8 took the source 25000 -> 24968 with 32 landing). The 11-bit
        # field at the count position was inert in every observed move, so the
        # amount is reported from the field the server actually reads. Width
        # beyond the decoded 4 bits is unverified (user reports larger "split"
        # amounts are possible; the field boundary is not yet re-proven).
        'amount': {'value': arguments['fromPocketSlot']['value'], 'source': 'command_argument',
                   'reason': 'Server reads the field at the fromPocketSlot position as the '
                             'quantity; verified against UI counts (fp=4 -> +4, fp=8 -> +8).'},
        'complete': True,
        'evidence': list(_EVIDENCE) + [
            '271 corpus inventory_move bodies round-trip byte-exact under these widths',
            'live moves seq 11/12 (2026-11-13) decode coherently',
            'amount semantics user-verified 2026-11-13: fromPocketSlot position = quantity',
        ],
    }


def _encode_inventory(body: bytes, edits: dict) -> bytes:
    decoded = _decode_inventory(body)
    if decoded is None:
        raise ValueError('malformed inventory_move body')
    unsupported = edits.keys() - decoded['arguments'].keys()
    if unsupported:
        raise ValueError('unsupported argument edits: ' + ', '.join(sorted(map(str, unsupported))))
    offsets = {name: (offset, width, minimum, maximum)
               for name, offset, width, minimum, maximum in _INVENTORY_FIELDS}
    value = _inventory_value(body)
    for name, new in edits.items():
        offset, width, minimum, maximum = offsets[name]
        if type(new) is not int:
            raise TypeError(name + ' must be an integer, not bool/float/string')
        if not minimum <= new <= maximum:
            raise ValueError(f'{name} {new} outside native range {minimum}..{maximum}')
        mask = ((1 << width) - 1) << offset
        value = (value & ~mask) | ((new - minimum) << offset)
    return _inventory_body(body, value)


def encode_command(body: bytes, edits: dict, *, slot_count: int | None = None) -> bytes:
    """Edit flat named integer arguments, preserving all other original bits.

    slot_count is an optional caller-verified runtime reference catalog count,
    not an edit and not a value inferred from the command. Without it, only
    an unambiguous slot index 0/1 can be changed to 0/1.
    """
    if (len(body) >= 13 + len(_INVENTORY)
            and body[13:13 + len(_INVENTORY)] == _INVENTORY):
        if not isinstance(edits, dict):
            raise TypeError('edits must be a dict of argument names to integer values')
        return _encode_inventory(body, edits)
    decoded = decode_command(body, slot_count=slot_count)
    if decoded is None:
        raise ValueError('unsupported or malformed laundering command')
    if not isinstance(edits, dict):
        raise TypeError('edits must be a dict of argument names to integer values')
    unsupported = edits.keys() - decoded['arguments'].keys()
    if unsupported:
        raise ValueError('unsupported command argument edits: ' + ', '.join(sorted(map(str, unsupported))))
    lane = int.from_bytes(body[5:13], 'little')
    for name, value in edits.items():
        field = decoded['arguments'][name]
        width = field['bit_width']
        if type(value) is not int:
            raise TypeError(name + ' must be an integer, not bool/float/string')
        if width is None:
            if field['value'] not in (0, 1) or value not in (0, 1):
                raise ValueError('slot edits beyond unambiguous 0/1 require the runtime reference catalog')
            width = 1  # common to every catalog compatible with the capture
        elif not field['minimum'] <= value <= field['maximum']:
            raise ValueError(name + ' is outside its native serializer range')
        start = field['bit_offset'] - 40
        mask = ((1 << width) - 1) << start
        lane = (lane & ~mask) | ((value - field['minimum']) << start)
    return body[:5] + lane.to_bytes(8, 'little') + body[13:]


def encode_experimental_command(body: bytes, edits: dict) -> bytes:
    """Intentional malformed-request test: negative amount as raw signed32.

    Canonical encode/decode remain unchanged. The 32nd amount bit explicitly
    consumes one bit of the reserved lane, without shifting any later bytes.
    """
    if type(edits) is not dict:
        raise TypeError('edits must be a dict')
    value = edits.get('amount')
    if type(value) is not int or value >= 0:
        return encode_command(body, edits)
    decoded = decode_command(body)
    if decoded is None or decoded['command'] != _TAKE.decode('ascii'):
        raise ValueError('Signed32 amount override requires laundering_take_dirty')
    if value < -(1 << 31):
        raise ValueError('Experimental amount must fit signed32')
    result = encode_command(body, {name:item for name,item in edits.items() if name != 'amount'})
    lane = int.from_bytes(result[5:13], 'little')
    start = _AMOUNT_OFFSET - 40
    mask = 0xffffffff << start
    lane = (lane & ~mask) | ((value & 0xffffffff) << start)
    return result[:5] + lane.to_bytes(8, 'little') + result[13:]


def decode_experimental_command(body: bytes) -> dict | None:
    """Signed32 interpretation for test previews, NOT claimed server decoding."""
    result = decode_command(body)
    if result is None or result['command'] != _TAKE.decode('ascii'):
        return None
    native_value = result['arguments']['amount']['value']
    word = (int.from_bytes(body[5:13], 'little') >> (_AMOUNT_OFFSET - 40)) & 0xffffffff
    value = word - (1 << 32) if word & (1 << 31) else word
    result['arguments']['amount'].update(value=value, bit_width=32, minimum=-(1 << 31),
        encoding='experimental-signed32-twos-complement', native_value=native_value, native_bit_width=31)
    result['amount'] = {'value':value, 'source':'experimental_signed32_override',
        'reason':'Intentional out-of-schema signed32 interpretation; actual server interpretation is unknown.'}
    result.update(complete=False, state='experimental', experimental=True,
        encoding_mode='experimental-signed32', native_amount_value=native_value,
        reason='Signed32 test interpretation, not the recovered canonical 31-bit serializer.')
    return result


def decode_command(body: bytes, *, slot_count: int | None = None) -> dict | None:
    """Decode a recognized complete application body; return None otherwise.

    complete concerns command wire arguments, not the inventory cash value.
    Without slot_count, a deposit remains incomplete even when index 1 is
    unambiguous. A slot reference name and cash amount need replicated state.
    """
    if slot_count is not None and (type(slot_count) is not int or not 2 <= slot_count <= 0x7fffffff):
        raise ValueError('slot_count must be a caller-verified catalog count in 2..INT32_MAX')
    if not isinstance(body, bytes):
        raise TypeError('body must be bytes')
    name = body[13:] if len(body) >= 13 else b''
    # Dispatch on the name PREFIX: an inventory_move body carries 4 overflow bytes
    # after the name, so `name == _INVENTORY` would never be true.
    if len(body) >= 13 + len(_INVENTORY) and body[13:13 + len(_INVENTORY)] == _INVENTORY:
        return _decode_inventory(body)
    if name not in (_TAKE, b'laundering_put') or body[0] != 1:
        return None
    lane = int.from_bytes(body[5:13], 'little')
    if lane & 0x1ff != len(name):
        return None
    entity = ((lane >> 9) & 0xfffff) - 1
    if name == b'laundering_put':
        # ReferencePrimitiveSerializer writes an enum index in
        # BitSize(enum.Count - 1) bits. Its runtime catalog is not in these
        # command bodies. For encoded 0/1, every legal nonzero width agrees;
        # a larger value is ambiguous without the catalog's count.
        width = None if slot_count is None else (slot_count - 1).bit_length()
        slot_lane = (lane >> 29) & 0x7fffffff
        slot = (slot_lane if slot_lane in (0, 1) else None) if width is None else (lane >> 29) & ((1 << width) - 1)
        if slot_count is not None and slot >= slot_count:
            return None
        return {
            'command': name.decode('ascii'),
            'arguments': {
                'entity_id': _argument(entity, 'int32', _ENTITY_OFFSET, _ENTITY_BITS, -1, 0xffffe),
                'slot': {'value': slot, 'type': 'InventorySlotDescription-reference-index',
                         'bit_offset': 69, 'bit_width': width, 'minimum': 0,
                         'maximum': None if slot_count is None else slot_count - 1,
                         'editable': slot is not None,
                         'safe_edit_values_without_catalog': [0, 1],
                         'reason': ('Runtime enum.Count controls the slot width; captured index 1 is width-independent.'
                                    if slot_count is None else 'Width supplied by caller-verified runtime enum.Count.')},
            },
            'amount': {'value': None, 'source': 'inventory_slot',
                       'reason': 'A deposit amount is not transmitted: the command references an inventory slot. Resolve its item/cumulative state first.'},
            'complete': slot_count is not None,
            'evidence': list(_EVIDENCE) + [
                'research/semantics/laundering-native-full.txt: _entityId plus _slot (InventorySlotDescription), no _amount',
                'research/semantics/generic-serializers-native.txt: ReferencePrimitiveSerializer<object>.WriteBinary at 0x1828c5150',
            ],
        }
    amount = (lane >> 29) & 0x7fffffff
    return {
        'command': _TAKE.decode('ascii'),
        'arguments': {
            'entity_id': _argument(entity, 'int32', _ENTITY_OFFSET, _ENTITY_BITS, -1, 0xffffe),
            'amount': _argument(amount, 'int32', _AMOUNT_OFFSET, _AMOUNT_BITS, 0, 0x7fffffff),
        },
        'amount': {'value': amount, 'source': 'command_argument',
                   'reason': 'LaunderingTakeDirtyMessage._amount is IntData(0, INT32_MAX), packed in 31 bits.'},
        'complete': True,
        'evidence': list(_EVIDENCE),
    }
