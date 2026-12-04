"""Offline, bounded ENet reliable-sequence and conditional app-counter ledger.

No packet parsing, checksums, sockets, game actions, locks, or background work.
The app32 field's runtime meaning is NOT established: using it opts into the
caller-validated sequence-linked counter model documented in sequence-design.md.
Use separate instances per session, channel and stream direction. Reliable
fragment envelopes are unsupported. After insertion the parent must keep
translation attached until that session ends; this module cannot undo an offset.
"""

from bisect import bisect_left
from copy import deepcopy

MASK16 = 0xFFFF
MASK32 = 0xFFFFFFFF


def _validate_uint(value: int, maximum: int, name: str) -> None:
    if type(value) is not int:
        raise TypeError(f"{name} must be a plain int (bool is not accepted)")
    if not 0 <= value <= maximum:
        raise ValueError(f"{name} must be in 0..{maximum}")


def _unwrap16(value: int, reference: int | None) -> int:
    if reference is None:
        return value
    if ((value - reference) & MASK16) == 0x8000:
        raise AmbiguousSequenceError("exact half-range sequence distance is ambiguous")
    return reference + ((value - reference + 0x8000) & MASK16) - 0x8000


class SequenceError(ValueError):
    """Unsafe or inconsistent sequence operation (state is left unchanged)."""


class InjectionNotReadyError(SequenceError):
    """No observed latest app baseline or originals still await acknowledgement."""


class AppCounterError(SequenceError):
    """The opt-in sequence-linked app-counter model is not satisfied."""


class MappingConflictError(SequenceError):
    """A retransmission disagrees with its immutable original mapping."""


class SequenceWindowError(SequenceError):
    """Forward progress or unacknowledged wire span exceeds the safe bound."""


class AmbiguousSequenceError(SequenceWindowError):
    """A 32768-step difference has no unique 16-bit serial interpretation."""


class HistoryExpiredError(SequenceError):
    """The mapping predates the retained horizon; never apply today's offset."""


class HistoryCapacityError(SequenceError):
    """Advancing the horizon would discard an unacknowledged command."""


class UnknownAckError(SequenceError):
    """An ACK has no known slot or provable pre-observation identity mapping."""


class SequenceLedger:
    """One directional reliable stream; its reverse-direction ENet ACKs only.

    All inputs require plain ints, excluding bool and int subclasses. Constructor
    bounds are wire-position spans in 1..32767, not negotiated ENet settings.
    Normal validation/domain errors leave this ledger unchanged. Concurrency and
    whole-datagram atomicity belong to the parent: clone, plan, validate, send,
    then replace the committed reference under the parent's transport lock.
    """

    def __init__(self, *, reliable_window: int = 4096, history_size: int = 8192):
        for name, value in (
            ("reliable_window", reliable_window), ("history_size", history_size)
        ):
            _validate_uint(value, 32767, name)
            if value == 0:
                raise ValueError(f"{name} must be in 1..32767")
        self._reliable_window = reliable_window
        self._history_size = history_size
        self._clients = {}
        self._wire = {}
        self._latest_client = None
        self._latest_original_app = None
        self._latest_wire = None
        self._insertions = 0
        self._cut_clients = []
        self._app_anchor_client = None
        self._app_anchor_counter = None
        self._retired_offset = 0
        self._retired_client_through = None
        self._identity_before = None

    def clone(self) -> "SequenceLedger":
        """Return an isolated planning ledger; commit by parent reference swap."""
        return deepcopy(self)

    @property
    def ready_for_inject(self) -> bool:
        """Whether latest original has observed app32, all originals ACK, and room."""
        if not self._has_injection_baseline():
            return False
        try:
            self._check_candidate(self._latest_wire + 1)
        except SequenceError:
            return False
        return True

    def _has_injection_baseline(self) -> bool:
        if self._latest_client is None:
            return False
        return self._latest_original_app is not None and all(
            entry["acknowledged"] for entry in self._clients.values()
        )

    def _check_candidate(self, wire: int) -> None:
        """Preflight a new pending slot, before making any state changes."""
        tail = wire if self._latest_wire is None else max(wire, self._latest_wire)
        floor = tail - self._history_size + 1
        if wire < floor:
            raise HistoryExpiredError("wire mapping is older than retained history")
        oldest = min([wire] + [w for w, e in self._wire.items() if not e["acknowledged"]])
        if tail - oldest >= self._reliable_window:
            raise SequenceWindowError("pending wire span exceeds the reliable window")
        if oldest < floor:
            raise HistoryCapacityError("history capacity would discard a pending command")

    def _prune(self) -> None:
        # _check_candidate guarantees that every expiring slot is acknowledged.
        # Retired insertion offsets need one scalar, not an ever-growing cut log.
        floor = self._latest_wire - self._history_size + 1
        expired_cuts = 0
        for wire in [w for w in self._wire if w < floor]:
            entry = self._wire.pop(wire)
            client = entry["client"]
            if client is None:
                client = entry["cut_client"]
                self._retired_offset += 1
                expired_cuts += 1
            else:
                del self._clients[client]
            if self._retired_client_through is None or client > self._retired_client_through:
                self._retired_client_through = client
        del self._cut_clients[:expired_cuts]

    def map_client(self, sequence16: int, app_counter32: int | None = None) -> dict:
        """Map an original command; return wire_sequence, app_counter, duplicate.

        A retained retransmission returns its first mapping, not today's offset.
        None denotes a command known to have no modeled app field, never a guess
        about an unrecognized application envelope. Non-None counters must satisfy
        both low16 == sequence16 - 1 and consistent full32 baseline progression.
        Retransmissions cannot change metadata, including None versus a counter.
        """
        _validate_uint(sequence16, MASK16, "sequence16")
        if app_counter32 is not None:
            _validate_uint(app_counter32, MASK32, "app_counter32")
        client = _unwrap16(sequence16, self._latest_client)
        if self._retired_client_through is not None and client <= self._retired_client_through:
            raise HistoryExpiredError("client mapping is older than retained history")
        if self._latest_client is not None and client - self._latest_client > self._reliable_window:
            raise SequenceWindowError("forward jump exceeds the reliable window")
        duplicate = client in self._clients
        if duplicate and self._clients[client]["original_app"] != app_counter32:
            raise MappingConflictError("retransmission changed the original app counter metadata")
        if app_counter32 is not None:
            if (app_counter32 & MASK16) != ((sequence16 - 1) & MASK16):
                raise AppCounterError("app counter low16 must equal sequence16 - 1")
            if self._app_anchor_client is not None:
                expected = (self._app_anchor_counter + client - self._app_anchor_client) & MASK32
                if app_counter32 != expected:
                    raise AppCounterError("app counter disagrees with the observed 32-bit baseline")
        if not duplicate:
            # Insertions AFTER C do not shift C itself, including late originals.
            offset = self._retired_offset + bisect_left(self._cut_clients, client)
            wire = client + offset
            self._check_candidate(wire)
            entry = {
                "client": client, "wire": wire,
                "original_app": app_counter32,
                "app": None if app_counter32 is None else (app_counter32 + offset) & MASK32,
                "acknowledged": False, "token": None,
            }
            self._clients[client] = entry
            self._wire[wire] = entry
            if self._identity_before is None:
                self._identity_before = client
            if self._latest_client is None or client > self._latest_client:
                self._latest_client = client
                self._latest_original_app = app_counter32
            self._latest_wire = (
                wire if self._latest_wire is None else max(wire, self._latest_wire)
            )
            if app_counter32 is not None and self._app_anchor_client is None:
                self._app_anchor_client = client
                self._app_anchor_counter = app_counter32
            self._prune()
        entry = self._clients[client]
        return {
            "wire_sequence": entry["wire"] & MASK16,
            "app_counter": entry["app"],
            "duplicate": duplicate,
        }

    def inject_after_latest(self) -> dict:
        """Allocate a NEW slot and return wire_sequence, app_counter, local token.

        This never sends anything. Retrying an injected command must reuse its
        original returned values/body; calling this again allocates another slot.
        Earlier injected ACKs may remain pending if window/history permit.
        """
        if not self._has_injection_baseline():
            raise InjectionNotReadyError("Injection requires latest app baseline and all original ACKs")
        self._check_candidate(self._latest_wire + 1)
        self._insertions += 1
        self._cut_clients.append(self._latest_client)
        wire = self._latest_wire + 1
        app = (self._latest_original_app + self._insertions) & MASK32
        token = f"injected-{self._insertions}"
        self._wire[wire] = {
            "client": None, "wire": wire, "app": app,
            "cut_client": self._latest_client,
            "acknowledged": False, "token": token,
        }
        self._latest_wire = wire
        self._prune()
        return {"wire_sequence": wire & MASK16, "app_counter": app, "token": token}

    def snapshot(self) -> dict:
        """Return detached, JSON-safe diagnostic state, not a restore format."""
        entries = [
            {
                "client_sequence": None if e["client"] is None else e["client"] & MASK16,
                "client_extended": e["client"], "wire_sequence": wire & MASK16,
                "wire_extended": wire, "original_app_counter": e.get("original_app"),
                "app_counter": e["app"], "injected": e["token"] is not None,
                "acknowledged": e["acknowledged"], "token": e["token"],
            }
            for wire, e in sorted(self._wire.items())
        ]
        return {
            "reliable_window": self._reliable_window,
            "history_size": self._history_size,
            "history_floor_wire_extended": (
                None if self._latest_wire is None
                else self._latest_wire - self._history_size + 1
            ),
            "retired_client_through": self._retired_client_through,
            "retired_insertion_offset": self._retired_offset,
            "latest_client_sequence": (
                None if self._latest_client is None else self._latest_client & MASK16
            ),
            "latest_wire_sequence": (
                None if self._latest_wire is None else self._latest_wire & MASK16
            ),
            "latest_client_extended": self._latest_client,
            "latest_wire_extended": self._latest_wire,
            "total_injected": self._insertions,
            "app_anchor_client_extended": self._app_anchor_client,
            "app_anchor_counter": self._app_anchor_counter,
            "latest_original_app_counter": self._latest_original_app,
            "pending_original": sum(not e["acknowledged"] and not e["injected"] for e in entries),
            "pending_injected": sum(not e["acknowledged"] and e["injected"] for e in entries),
            "ready_for_inject": self.ready_for_inject,
            "retained_entries": len(entries),
            "retained_insertion_checkpoints": len(self._cut_clients),
            "entries": entries,
        }

    def map_server_ack(self, server_sequence16: int) -> dict:
        """Translate an ACK body's receivedReliableSequenceNumber, not its header.

        Injected slots always return client_sequence=None. Unknown ACKs infer
        identity only strictly before first observation, inside retained history;
        other unknown/expired/ambiguous ACKs raise, never guess an offset.
        """
        _validate_uint(server_sequence16, MASK16, "server_sequence16")
        if self._latest_wire is None:
            raise UnknownAckError("unknown ACK before any original was observed")
        wire = _unwrap16(server_sequence16, self._latest_wire)
        if wire < self._latest_wire - self._history_size + 1:
            raise HistoryExpiredError("ACK is older than retained history")
        entry = self._wire.get(wire)
        if entry is None:
            if wire < self._identity_before:
                return {
                    "client_sequence": server_sequence16, "injected": False,
                    "known": False, "token": None,
                }
            raise UnknownAckError("unknown ACK: no observed original or injected slot")
        entry["acknowledged"] = True
        return {
            "client_sequence": None if entry["client"] is None else entry["client"] & MASK16,
            "injected": entry["token"] is not None,
            "known": True, "token": entry["token"],
        }
