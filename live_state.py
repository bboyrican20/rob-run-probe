"""Resident live game-state mirror for the broker.

One instance lives inside LiveBridge and is the single anchoring point for
everything an experimenter otherwise has to re-derive per packet:

  * connection view per flow: last client reliable sequence, application
    counter, injection offset, last activity time;
  * mode: which container (if any) the client currently has open;
  * inventory ledger: slot -> count, with provenance on every value:
      'anchor'    - human/UI observation, authoritative ground truth
      'observed'  - decoded from the client's own acked commands
      'predicted' - applied from our acked injections/edits
  * pending commands keyed by application counter, matched to inbound
    server ACK/fail by request id, so every accepted move is applied to the
    ledger the moment the server confirms it - this is the pre/post readback
    channel the wire does not provide.

The state is published in bridge-status.json every control tick, so any
helper reads it with zero request traffic. Ground truth enters through the
'anchor' request op (the operator can see the inventory in game; the wire
state stream is session-keyed and unreadable).

This module performs no I/O of its own and never raises on game-data input:
state tracking must never break packet forwarding, so the bridge wraps every
call and journals failures as 'state-error' events instead.

Verified constants (evidence in worklist/FINDINGS.md, 2026-11-13):
  * inventory slot indices are 0-based; the inventory has 18 slots (0..17)
  * the 4-bit field the codec labels fromPocketSlot is what the server
    transfers as the amount (fp=4 moved 4, fp=8 moved 8, user-observed)
  * the field the codec labels count (11 bits) is inert in every observed move
  * reply payloads cd/ce are status + tick; they carry no amounts
"""
from __future__ import annotations

import datetime
import time
from collections import OrderedDict

INVENTORY_SLOTS = 18          # user-verified, 0-based indices 0..17
SOURCE_INVENTORY = 0          # fromSource/toSource value for the player inventory

_PENDING_LIMIT = 512
_ANCHOR_LIMIT = 64
_MOVE_LIMIT = 128


def _utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def entity_from_body(body: bytes) -> int | None:
    """Single-argument entity commands (open_*/close_*): 20-bit id, bias -1."""
    if len(body) < 13 or body[0] != 1:
        return None
    return ((int.from_bytes(body[5:13], 'little') >> 9) & 0xFFFFF) - 1


def move_arguments(decoded: dict) -> dict | None:
    """Extract (amount, from_slot, to_slot, cross-store target) from a decode.

    Returns None when the decode is not an inventory_move. The amount comes
    from the field the codec labels fromPocketSlot: that is the position the
    server was observed to read as the transferred quantity.
    """
    if not isinstance(decoded, dict) or decoded.get('command') != 'inventory_move':
        return None
    args = decoded.get('arguments') or {}
    try:
        get = lambda name: args[name]['value']
        return {'amount': get('fromPocketSlot'),
                'from_source': get('fromSource'),
                'from_slot': get('fromInventorySlot'),
                'to_source': get('toSource'),
                'to_slot': get('toInventorySlot'),
                'to_entity': get('toEntityId'),
                'from_entity': get('fromEntityId')}
    except (KeyError, TypeError):
        return None


class LiveState:
    def __init__(self, emit=None, clock=time.monotonic):
        self.emit = emit or (lambda event: None)
        self.clock = clock
        self.flows = {}                 # str(flow) -> connection view
        self.open_container = None      # entity id or None
        self.inventory = {}             # str(slot) -> cell dict
        self.money_total = {'value': None, 'provenance': None, 'updated_utc': None}
        self.pending = OrderedDict()    # app_counter -> command record
        self.anchors = []
        self.moves = []

    # ------------------------------------------------------------------ views

    def _cell(self, slot: int) -> dict:
        return self.inventory.setdefault(str(slot), {'count': None, 'provenance': None,
                                                     'updated_utc': None, 'deltas': []})

    def snapshot(self) -> dict:
        """Compact, JSON-safe view published in bridge-status.json."""
        return {
            'mode': {'open_container': self.open_container},
            'inventory': {slot: {'count': cell['count'], 'provenance': cell['provenance'],
                                 'updated_utc': cell['updated_utc']}
                          for slot, cell in sorted(self.inventory.items(),
                                                   key=lambda kv: int(kv[0]))},
            'money_total': dict(self.money_total),
            'flows': {key: dict(view) for key, view in self.flows.items()},
            'pending_acks': len(self.pending),
            'anchors_recent': list(self.anchors[-5:]),
            'moves_recent': list(self.moves[-10:]),
        }

    def to_json(self) -> dict:
        """Persisted subset: everything that survives a broker respawn."""
        return {'open_container': self.open_container,
                'inventory': self.inventory,
                'money_total': self.money_total,
                'anchors': self.anchors[-_ANCHOR_LIMIT:],
                'moves': self.moves[-_MOVE_LIMIT:]}

    @classmethod
    def from_json(cls, data: dict, **kwargs) -> 'LiveState':
        state = cls(**kwargs)
        if isinstance(data, dict):
            state.open_container = data.get('open_container')
            if isinstance(data.get('inventory'), dict):
                state.inventory = {str(k): v for k, v in data['inventory'].items()
                                   if isinstance(v, dict)}
            if isinstance(data.get('money_total'), dict):
                state.money_total.update(data['money_total'])
            if isinstance(data.get('anchors'), list):
                state.anchors = [a for a in data['anchors'] if isinstance(a, dict)]
            if isinstance(data.get('moves'), list):
                state.moves = [m for m in data['moves'] if isinstance(m, dict)]
        return state

    # -------------------------------------------------------------- observation

    def observe_outbound(self, flow, sequence, app_counter, name, decoded, origin,
                         entity=None):
        """Record a command that just went on the wire (client, injected, edited).

        `decoded` is the codec decode (used for inventory_move); `entity` is the
        single entity argument of open_*/close_* commands.
        """
        now = _utc()
        view = self.flows.setdefault(str(tuple(flow)) if not isinstance(flow, str) else flow, {})
        view.update({'last_client_sequence': sequence, 'app_counter': app_counter,
                     'last_activity_utc': now, 'last_command': name, 'last_origin': origin})
        record = None
        if name and (name.startswith('open_') or name.startswith('close_')):
            if isinstance(entity, int):
                self.open_container = None if name.startswith('close_') else entity
                self.emit({'type': 'state-mode', 'open_container': self.open_container,
                           'command': name, 'origin': origin})
        move = move_arguments(decoded)
        if move is not None and isinstance(app_counter, int):
            record = {'app_counter': app_counter, 'origin': origin, 'move': move, 'at': now}
            self.pending[app_counter] = record
            self.pending.move_to_end(app_counter)
            while len(self.pending) > _PENDING_LIMIT:
                self.pending.popitem(last=False)
        return record

    def update_pending(self, app_counter, decoded, origin):
        """Replace a pending record's arguments after an in-place edit.

        The application counter survives an edit unchanged, so the ACK still
        matches; the ledger must apply the EDITED arguments, not the original.
        """
        record = self.pending.get(app_counter)
        move = move_arguments(decoded)
        if record is not None and move is not None:
            record['move'] = move
            record['origin'] = origin
            record['edited'] = True

    def observe_ack(self, request_id, accepted: bool):
        """Match a server ACK/fail to a pending command and apply it.

        This is the acceptance readout: the reply id equals the application
        counter. Only now does a move touch the ledger - unacked commands never
        change state, which is what makes NO-REPLY visibly different from
        ACCEPTED in the mirror.
        """
        record = self.pending.pop(request_id, None)
        if record is None:
            return None
        move = record['move']
        outcome = {'app_counter': request_id, 'origin': record['origin'],
                   'accepted': bool(accepted), 'move': move, 'at': _utc()}
        if accepted:
            self._apply(move, 'predicted' if record['origin'] in ('injected', 'edited')
                        else 'observed', outcome)
            self.moves.append(outcome)
            del self.moves[:-_MOVE_LIMIT]
        self.emit({'type': 'state-move', **outcome})
        return outcome

    # -------------------------------------------------------------- mutation

    def _apply(self, move: dict, provenance: str, outcome: dict):
        amount, fs, ts = move['amount'], move['from_source'], move['to_source']
        if fs == SOURCE_INVENTORY:
            cell = self._cell(move['from_slot'])
            if isinstance(cell['count'], int):
                cell['count'] -= amount
            cell['provenance'] = provenance
            cell['updated_utc'] = outcome['at']
            cell['deltas'] = (cell['deltas'] + [-amount])[-8:]
            outcome['from_after'] = cell['count']
        if ts == SOURCE_INVENTORY:
            cell = self._cell(move['to_slot'])
            if isinstance(cell['count'], int):
                cell['count'] += amount
            cell['provenance'] = provenance
            cell['updated_utc'] = outcome['at']
            cell['deltas'] = (cell['deltas'] + [amount])[-8:]
            outcome['to_after'] = cell['count']
        else:
            outcome['external_destination'] = {'entity': move['to_entity'],
                                               'slot': move['to_slot'],
                                               'amount': amount}
        if isinstance(self.money_total['value'], int) and fs == SOURCE_INVENTORY != ts:
            self.money_total['value'] -= amount
            self.money_total['provenance'] = provenance
            self.money_total['updated_utc'] = outcome['at']

    def anchor(self, *, slots=None, money=None, container=None, note=None,
               source='user-ui'):
        """Record authoritative ground truth and report divergence.

        The operator reads the game UI; this is the authoritative channel the
        wire cannot provide. Returns the anchor record including every slot
        where the ledger disagreed with the observation - the exact pre/post
        check the duplication question needs.
        """
        now = _utc()
        divergences = []
        if slots:
            for slot, count in sorted(slots.items(), key=lambda kv: int(kv[0])):
                cell = self._cell(int(slot))
                if isinstance(cell['count'], int) and cell['count'] != count:
                    divergences.append({'slot': int(slot), 'expected': cell['count'],
                                        'observed': count,
                                        'provenance_was': cell['provenance']})
                self.inventory[str(int(slot))] = {'count': int(count),
                                                  'provenance': 'anchor',
                                                  'updated_utc': now, 'deltas': []}
        if money is not None:
            if (isinstance(self.money_total['value'], int)
                    and self.money_total['value'] != int(money)):
                divergences.append({'field': 'money_total',
                                    'expected': self.money_total['value'],
                                    'observed': int(money),
                                    'provenance_was': self.money_total['provenance']})
            self.money_total = {'value': int(money), 'provenance': 'anchor',
                                'updated_utc': now}
        if container is not None:
            self.open_container = int(container) if int(container) >= 0 else None
        record = {'at': now, 'source': source, 'slots': {str(int(k)): int(v) for k, v in (slots or {}).items()},
                  'money': money, 'container': container, 'note': note,
                  'divergences': divergences}
        self.anchors.append(record)
        del self.anchors[:-_ANCHOR_LIMIT]
        self.emit({'type': 'state-anchor', **record})
        return record


# ------------------------------------------------------------------ gates


def gate_move(decoded: dict, state: LiveState) -> tuple[list[str], list[str]]:
    """Split what we know about a would-be inventory_move into refusals/warnings.

    Refusals are verified-fact violations only; warnings carry hypotheses and
    stale-state risks. A gate that cannot fail is not a gate - but a gate that
    blocks an unverified hypothesis is how the 72-leaf misclassification
    happened, so the line between the two lists is the anchor discipline.
    """
    refusals, warnings = [], []
    move = move_arguments(decoded)
    if move is None:
        return refusals, warnings
    for side, source, slot in (('from', move['from_source'], move['from_slot']),
                               ('to', move['to_source'], move['to_slot'])):
        if source == SOURCE_INVENTORY and not 0 <= slot < INVENTORY_SLOTS:
            refusals.append(
                f'{side}_slot {slot} outside verified inventory range 0..{INVENTORY_SLOTS - 1} '
                f'(0-based, 18 slots, user-verified 2026-11-13)')
    if not isinstance(move['amount'], int) or move['amount'] < 1:
        warnings.append('amount field (fromPocketSlot position) is not >= 1; '
                        'the server reads this field as the quantity')
    if move['to_source'] != SOURCE_INVENTORY:
        if state.open_container is None:
            warnings.append('cross-store destination but no container open in the mirror; '
                            'server may drop (mode hypothesis, unverified)')
        elif move['to_entity'] not in (state.open_container, -1):
            warnings.append(f'cross-store to entity {move["to_entity"]} but the open '
                            f'container is {state.open_container} (mode hypothesis)')
    if move['from_source'] == SOURCE_INVENTORY:
        source_cell = state.inventory.get(str(move['from_slot'])) or {}
        if (isinstance(source_cell.get('count'), int)
                and isinstance(move['amount'], int)
                and move['amount'] > source_cell['count']):
            warnings.append(f'amount {move["amount"]} exceeds anchored source slot '
                            f'{move["from_slot"]} count {source_cell["count"]} '
                            f'(deliberate over-draw test or stale anchor)')
    return refusals, warnings
