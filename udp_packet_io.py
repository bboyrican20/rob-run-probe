"""Strict IPv4/UDP packet boundary and checksum helpers; no sending code."""
import ctypes
from ctypes import wintypes as w
import socket
import struct


def parse_ipv4_udp(raw):
    if not isinstance(raw, bytes) or len(raw) < 20:
        raise ValueError('Expected a complete immutable IPv4 packet')
    if raw[0] >> 4 != 4:
        raise ValueError('Only IPv4 is enabled for this scoped test flow')
    ihl = (raw[0] & 15) * 4
    total = struct.unpack_from('!H', raw, 2)[0]
    if ihl < 20 or ihl > 60 or total != len(raw) or len(raw) < ihl + 8:
        raise ValueError('Invalid/truncated IPv4/UDP packet lengths')
    if raw[9] != 17:
        raise ValueError('Packet is not UDP')
    if struct.unpack_from('!H', raw, 6)[0] & 0x3fff:
        raise ValueError('Fragmented IPv4 datagrams are not edited')
    sport, dport, udp_length, checksum = struct.unpack_from('!HHHH', raw, ihl)
    if udp_length < 8 or udp_length != len(raw) - ihl:
        raise ValueError('UDP length does not match complete IPv4 payload')
    return {'src': socket.inet_ntop(socket.AF_INET, raw[12:16]),
            'dst': socket.inet_ntop(socket.AF_INET, raw[16:20]),
            'sport': sport, 'dport': dport, 'ip_header_bytes': ihl,
            'udp_bytes': udp_length, 'payload': raw[ihl + 8:]}


def replace_udp_payload(raw, payload):
    view = parse_ipv4_udp(raw)
    if not isinstance(payload, bytes):
        raise ValueError('Replacement payload must be immutable bytes')
    ihl = view['ip_header_bytes']
    total = ihl + 8 + len(payload)
    if total > 65535:
        raise ValueError('Replacement exceeds IPv4 packet size')
    result = bytearray(raw[:ihl + 8])
    struct.pack_into('!H', result, 2, total)
    struct.pack_into('!H', result, ihl + 4, 8 + len(payload))
    result[10:12] = b'\x00\x00'
    result[ihl + 6:ihl + 8] = b'\x00\x00'
    return bytes(result) + payload


def internet_checksum(data):
    if len(data) % 2:
        data += b'\x00'
    value = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def recalculate_checksums(dll, raw, address):
    before = parse_ipv4_udp(raw)
    dll.WinDivertHelperCalcChecksums.argtypes = [ctypes.c_void_p, w.UINT, ctypes.c_void_p, ctypes.c_uint64]
    dll.WinDivertHelperCalcChecksums.restype = w.BOOL
    packet = ctypes.create_string_buffer(raw)
    if not dll.WinDivertHelperCalcChecksums(packet, len(raw), ctypes.byref(address), 0):
        raise RuntimeError('WinDivert could not calculate IPv4/UDP checksums')
    result = packet.raw[:len(raw)]
    if parse_ipv4_udp(result)['payload'] != before['payload']:
        raise RuntimeError('Network checksum preparation changed application payload')
    return result
