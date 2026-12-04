"""Offline checksum-enabled, uncompressed ENet datagram helpers.

The observed callback is ENet's CRC32/ISO-HDLC, not cryptographic authentication.
Replace the four checksum bytes with the peer's four raw connectID bytes, CRC the
entire datagram, and store the CRC in network (big-endian) order. connect_id and
connect_id_hex represent substituted bytes exactly, not a re-endianized integer.

Source: lsalzman/enet commit 5a9c537fd464b3c6d3c55e1d3bd47588faf71b42,
packet.c enet_crc32 and protocol.c checksum send/receive paths. See the local
checksum-research.json for source hashes, capture evidence and limitations.

Framing checks are bounded to 32 complete ENet commands; they do not establish
peer/session validity, reliable-sequence acceptance or application semantics.
Compressed frames are deliberately unsupported: upstream checks the decompressed
command bytes, so CRCing compressed wire bytes would be incorrect. No I/O,
sockets, packet transmission, DLL loading or game modification is performed.
"""
from __future__ import annotations

import zlib


def checksum_field_offset(data: bytes) -> int:
    """Return the checksum slot after the optional sent-time field."""
    if len(data) < 2:
        raise ValueError("Truncated ENet peer header")
    offset = 4 if int.from_bytes(data[:2], "big") & 0x8000 else 2
    if len(data) < offset + 4:
        raise ValueError("Truncated sent-time/checksum header")
    return offset


_COMMAND_SIZES = (0, 8, 48, 44, 8, 4, 6, 8, 24, 8, 12, 16, 24)


def _validated_offset(data: bytes) -> int:
    """Require complete, uncompressed command framing, not peer state validity."""
    offset = checksum_field_offset(data)
    if int.from_bytes(data[:2], "big") & 0x4000:
        raise ValueError("Compressed ENet frames require the matching decompressor")
    cursor = offset + 4
    if cursor == len(data):
        raise ValueError("No ENet commands in datagram")
    command_count = 0
    while cursor < len(data):
        command_count += 1
        if command_count > 32:
            raise ValueError("More than 32 ENet commands")
        if len(data) - cursor < 4:
            raise ValueError("Truncated ENet command header")
        command = data[cursor] & 0x0F
        if not 1 <= command < len(_COMMAND_SIZES):
            raise ValueError("Invalid ENet command number")
        fixed_size = _COMMAND_SIZES[command]
        if len(data) - cursor < fixed_size:
            raise ValueError("Truncated ENet command fixed header")
        payload_length = 0
        if command == 6:
            payload_length = int.from_bytes(data[cursor + 4:cursor + 6], "big")
        elif command in (7, 8, 9, 12):
            payload_length = int.from_bytes(data[cursor + 6:cursor + 8], "big")
        cursor += fixed_size + payload_length
        if cursor > len(data):
            raise ValueError("Truncated ENet command payload")
    return offset


def _validate_parameters(connect_id: bytes, checksum_byte_order: str) -> None:
    if not isinstance(connect_id, bytes) or len(connect_id) != 4:
        raise ValueError("connect_id must be exactly four raw bytes")
    if checksum_byte_order not in ("big", "little"):
        raise ValueError("checksum_byte_order must be 'big' or 'little'")


def verify_datagram(data: bytes, connect_id: bytes, checksum_byte_order: str = "big") -> bool:
    """Check framing and substituted CRC32; return False for malformed frames."""
    _validate_parameters(connect_id, checksum_byte_order)
    try:
        offset = _validated_offset(data)
    except ValueError:
        return False
    substituted = data[:offset] + connect_id + data[offset + 4:]
    expected = zlib.crc32(substituted).to_bytes(4, checksum_byte_order)
    return data[offset:offset + 4] == expected


def repair_datagram(data: bytes, connect_id: bytes, checksum_byte_order: str = "big") -> bytes:
    """Return a new datagram with only its four checksum bytes recomputed."""
    _validate_parameters(connect_id, checksum_byte_order)
    offset = _validated_offset(data)
    substituted = data[:offset] + connect_id + data[offset + 4:]
    field = zlib.crc32(substituted).to_bytes(4, checksum_byte_order)
    return data[:offset] + field + data[offset + 4:]


def recover_connect_id(samples: list[bytes]) -> dict:
    """Recover four substituted bytes by a bounded 32-variable GF(2) solve.

    Only the standard ENet CRC32 callback and two checksum byte orders are
    considered. No seed brute force, authentication bypass, or I/O is used.
    """
    if not samples:
        raise ValueError("No datagrams supplied for connectID recovery")
    first = samples[0]
    offset = checksum_field_offset(first)
    zeroed = first[:offset] + b"\x00" * 4 + first[offset + 4:]
    baseline = zlib.crc32(zeroed)
    basis = [None] * 32
    for bit in range(32):
        slot = (1 << bit).to_bytes(4, "little")
        column = zlib.crc32(first[:offset] + slot + first[offset + 4:]) ^ baseline
        combination = 1 << bit
        while column:
            pivot = column.bit_length() - 1
            if basis[pivot] is None:
                basis[pivot] = (column, combination)
                break
            column ^= basis[pivot][0]
            combination ^= basis[pivot][1]
    if any(row is None for row in basis):
        raise ValueError("CRC32 connectID influence matrix is not full rank")

    candidates = []
    for order in ("big", "little"):
        residual = int.from_bytes(first[offset:offset + 4], order) ^ baseline
        solution = 0
        while residual:
            pivot = residual.bit_length() - 1
            residual ^= basis[pivot][0]
            solution ^= basis[pivot][1]
        connect_id = solution.to_bytes(4, "little")
        if all(verify_datagram(data, connect_id, order) for data in samples):
            candidates.append({
                "connect_id_hex": connect_id.hex(),
                "checksum_byte_order": order,
                "scheme": "enet_crc32_connect_id_substitution",
                "validated_count": len(samples),
                "gf2_rank": 32,
                "recovery_crc_evaluations": 33,
            })
    if not candidates:
        raise ValueError("No common ENet CRC32/connectID model validates every sample")
    if len(candidates) != 1:
        raise ValueError("Ambiguous checksum byte order; provide additional distinct datagrams")
    return candidates[0]
