"""MengLing v3 draft 02. Run with python3 mengling_v3_vectors.py.
Independent wire-format and state model. No network or cryptographic verification.
"""
import struct
import unittest


def frame(data, credit=1024, tcp=True, enabled=True, offset=0):
    """One complete frame at end of input. Test mask is bytes(range(32))."""
    if not data:
        return 'eof'
    if len(data) < 4:
        return 'short_header'
    header = bytes(v ^ ((i + offset) % 32) for i, v in enumerate(data[:4]))
    n, p = struct.unpack('>HH', header)
    if n > (32768 if tcp else 16384) or (tcp and not n) or p > 256:
        return 'size'
    credit = min(4096, credit + n)
    if p and (not enabled or not n or p * 16 > credit):
        return 'budget'
    if len(data) < 4 + n:
        return 'short_payload'
    if len(data) < 4 + n + p:
        return 'short_padding'
    if len(data) != 4 + n + p:
        return 'extra_input'
    return data[4:4+n], credit - 16*p, (offset + 4) % 32


def varint(buf):
    if not buf:
        raise ValueError
    size = 1 << (buf[0] >> 6)
    if len(buf) < size:
        raise ValueError
    return int.from_bytes(buf[:size], 'big') & ((1 << (8*size-2))-1), buf[size:]


def datagram(buf):
    """RFC 9297 error model. No stream registry or connection I/O."""
    try:
        q, rest = varint(buf)
    except ValueError:
        return 'H3_DATAGRAM_ERROR'
    if q >= 1 << 60:
        return 'H3_DATAGRAM_ERROR'
    try:
        context, body = varint(rest)
    except ValueError:
        return 'invalid_context'
    return 'drop' if context else (q*4, body)


class Vectors(unittest.TestCase):
    def test_cursor(self):
        a = frame(bytes.fromhex('00 02 02 03 41 42 43'))
        self.assertEqual(a, (b'ABC', 1027, 4))
        self.assertEqual(frame(bytes.fromhex('04 04 06 07 44'), a[1], offset=a[2]),
                         (b'D', 1028, 8))
        self.assertEqual(frame(bytes.fromhex('10 12 12 13 41 42 43'), offset=16)[0], b'ABC')

    def test_frame_boundaries(self):
        for raw, expected in [('', 'eof'), ('00 02 02', 'short_header'),
                              ('00 02 02 03 41 42', 'short_payload'),
                              ('00 00 02 02 41', 'short_padding'),
                              ('00 00 03 02', 'size'), ('00 01 02 03', 'size')]:
            with self.subTest(raw=raw):
                self.assertEqual(frame(bytes.fromhex(raw)), expected)
        self.assertEqual(frame(bytes.fromhex('00 01 02 03'), tcp=False)[0], b'')
        self.assertEqual(frame(bytes.fromhex('00 01 02 02 00'), tcp=False), 'budget')

    def test_padding(self):
        self.assertEqual(frame(bytes.fromhex('00 11 02 42') + bytes(81))[1], 0)
        self.assertEqual(frame(bytes.fromhex('00 11 02 41') + bytes(82)), 'budget')
        self.assertEqual(frame(bytes.fromhex('00 00 02 02 41 00'), enabled=False), 'budget')

    def test_quarter_stream(self):
        for raw, expected in [('0100414243', (4, b'ABC')), ('404000', (256, b'')),
                              ('010141', 'drop'), ('01', 'invalid_context'),
                              ('40', 'H3_DATAGRAM_ERROR'),
                              ('d00000000000000000', 'H3_DATAGRAM_ERROR'),
                              ('cfffffffffffffff00', ((1 << 62)-4, b''))]:
            with self.subTest(raw=raw):
                self.assertEqual(datagram(bytes.fromhex(raw)), expected)

    def test_auth_binding_precheck(self):
        # Synthetic exporter bytes only. The real server verifies both signatures next.
        a, b, challenge = bytes(32), bytes([1])*32, 'ab'*32
        def matches(pending, conn, echoed):
            record = pending.pop('sid', None)
            return record is not None and record == (conn, echoed)
        pending = {'sid': (a, challenge)}
        self.assertFalse(matches(pending, b, challenge))
        self.assertFalse(matches(pending, a, challenge))
        self.assertFalse(matches({'sid': (a, challenge)}, a, challenge.upper()))
        self.assertTrue(matches({'sid': (a, challenge)}, a, challenge))


if __name__ == '__main__':
    unittest.main(verbosity=2)
