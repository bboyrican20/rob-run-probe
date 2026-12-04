"""Offline Kefir application envelopes, not an ENet/socket implementation.

Native contract: NetworkProtocol.EncodeRequest writes byte 1, little-endian
System.Int32 request ID, then the opaque serialized value (no length field).
See research/rpc/findings.md for preferred-image addresses and evidence limits.
No module in this file performs I/O, connects, sends, or changes sequence IDs.
"""
from dataclasses import dataclass
import struct


def _require_bytes(value: bytes) -> None:
    if type(value) is not bytes:
        raise TypeError('Envelope and payload inputs must be immutable bytes')


@dataclass(frozen=True)
class RequestEnvelope:
    request_id: int
    payload: bytes


def decode_request(data: bytes) -> RequestEnvelope:
    """Decode one client reliable request, not a bare unreliable message."""
    _require_bytes(data)
    if len(data) < 5:
        raise ValueError('Request needs a complete five-byte header')
    if data[0] != 1:
        raise ValueError('Expected client request marker 1')
    return RequestEnvelope(struct.unpack_from('<i', data, 1)[0], data[5:])


@dataclass(frozen=True)
class ServerPacket:
    kind: str
    request_id: int | None
    payload: bytes


def decode_server_packet(data: bytes) -> ServerPacket:
    """Native reliable receive format: 0 + value, 1/2 + int32 + value.

    Marker 1 is ACK in this direction, although it is REQUEST outbound.
    An ACK payload is a serialized response, not a transport acknowledgement.
    Bare channel-1/unreliable values must not be passed to this decoder.
    """
    _require_bytes(data)
    if not data:
        raise ValueError('Server packet needs a marker byte')
    marker = data[0]
    if marker == 0:
        return ServerPacket('request', None, data[1:])
    if marker not in (1, 2):
        raise ValueError('Unknown server packet marker')
    if len(data) < 5:
        raise ValueError('Server response needs a complete five-byte header')
    return ServerPacket('ack' if marker == 1 else 'fail',
                        struct.unpack_from('<i', data, 1)[0], data[5:])


@dataclass(frozen=True)
class ApplicationPacket:
    kind: str
    request_id: int | None
    payload: bytes


def decode_application(data: bytes, *, direction: str, channel: int,
                       command_id: int) -> ApplicationPacket:
    """Decode only established transport contexts, preserving bare data.

    Use this at the bridge seam rather than guessing a wrapper from byte 0.
    Context names are the reader's literal 'in'/'out'. Channel 1 command 9
    is bare serialized data; even a leading 0/1/2 is NOT a protocol marker.
    Other channels/commands and authorization are intentionally unsupported;
    a live caller must pass unsupported traffic unchanged, never guess edits.
    """
    _require_bytes(data)
    if direction not in ('in', 'out') or type(channel) is not int or type(command_id) is not int:
        raise ValueError('Expected explicit in/out direction and integer ENet context')
    if channel == 1 and command_id == 9:
        return ApplicationPacket('unreliable', None, data)
    if channel != 0 or command_id != 6:
        raise ValueError('Unsupported application transport context')
    if direction == 'out':
        request = decode_request(data)
        return ApplicationPacket('client_request', request.request_id, request.payload)
    response = decode_server_packet(data)
    return ApplicationPacket('server_'+response.kind, response.request_id, response.payload)


def replace_request_payload(original: bytes, payload: bytes) -> bytes:
    """Replace an intercepted request's value, preserving its exact header.

    This is NOT request injection and does not allocate or offset any counter.
    Caller owns ENet framing/length/CRC repair and consistent retransmissions.
    """
    decode_request(original)
    _require_bytes(payload)
    return original[:5] + payload


def encode_request(request_id: int, payload: bytes) -> bytes:
    """Encode the proven five-byte request header and opaque value bytes."""
    _require_bytes(payload)
    if type(request_id) is not int or not -2147483648 <= request_id <= 2147483647:
        raise ValueError('Request ID must be an exact signed int32')
    return b'\x01' + struct.pack('<i', request_id) + payload
