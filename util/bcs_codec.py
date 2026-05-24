import ctypes
import os
import re
import struct
from collections import Counter
from Crypto.Cipher import Blowfish


BCS_HEADER_SIZE = 24
BCS_KEY = b"TLibDefKey"
DEFAULT_STRING_OP = 0x00003B03
DEFAULT_EMPTY_OP = 0x77593C00
_NATIVE_LZSS = None
_NATIVE_LZSS_LOAD_FAILED = False


def _blowfish_crypt(data, key, decrypt=False):
    cipher = Blowfish.new(key, Blowfish.MODE_ECB)
    length = len(data) & ~7
    result = bytearray(len(data))

    for offset in range(0, length, 8):
        v1, v2 = struct.unpack_from("<II", data, offset)
        block = struct.pack(">II", v1, v2)
        block = cipher.decrypt(block) if decrypt else cipher.encrypt(block)
        v1, v2 = struct.unpack(">II", block)
        struct.pack_into("<II", result, offset, v1, v2)

    result[length:] = data[length:]
    return bytes(result)


def is_bcs(data):
    return len(data) >= BCS_HEADER_SIZE and data[:3] in (b"TSV", b"BCS")


def _lzss_decompress(data, skip, out_len, invert=False):
    frame = bytearray(0x1000)
    frame_pos = 0xFEE
    frame_mask = 0xFFF
    src = skip
    dst = bytearray()
    ctl = 2

    while len(dst) < out_len and src < len(data):
        ctl >>= 1
        if ctl == 1:
            ctl = data[src] | 0x100
            src += 1

        if ctl & 1:
            value = data[src]
            src += 1
            frame[frame_pos & frame_mask] = value
            frame_pos += 1
            dst.append((~value & 0xFF) if invert else value)
        else:
            if src + 1 >= len(data):
                break
            lo = data[src]
            hi = data[src + 1]
            src += 2
            offset = ((hi & 0xF0) << 4) | lo
            count = min((~hi & 0x0F) + 3, out_len - len(dst))
            for _ in range(count):
                value = frame[offset & frame_mask]
                offset += 1
                frame[frame_pos & frame_mask] = value
                frame_pos += 1
                dst.append((~value & 0xFF) if invert else value)

    if len(dst) != out_len:
        raise ValueError(f"LZSS output size mismatch: expected {out_len}, got {len(dst)}")
    return bytes(dst)


def _load_native_lzss():
    global _NATIVE_LZSS, _NATIVE_LZSS_LOAD_FAILED
    if _NATIVE_LZSS is not None or _NATIVE_LZSS_LOAD_FAILED:
        return _NATIVE_LZSS

    dll_path = os.path.join(os.path.dirname(__file__), "lzss.dll")
    try:
        dll = ctypes.CDLL(dll_path)
        dll.lzss_compress.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        dll.lzss_compress.restype = ctypes.c_int
        _NATIVE_LZSS = dll
    except OSError:
        _NATIVE_LZSS_LOAD_FAILED = True
    return _NATIVE_LZSS


def _lzss_compress_native(data):
    dll = _load_native_lzss()
    if dll is None:
        return None

    out_capacity = len(data) + (len(data) // 8) + 32
    src_buffer = ctypes.create_string_buffer(data)
    out_buffer = ctypes.create_string_buffer(out_capacity)
    written = dll.lzss_compress(src_buffer, len(data), out_buffer, out_capacity)
    if written <= 0:
        return None
    return out_buffer.raw[:written]


def _lzss_compress_python(data):
    frame = bytearray(0x1000)
    frame_pos = 0xFEE
    frame_mask = 0xFFF
    output = bytearray()
    src = 0

    while src < len(data):
        control_pos = len(output)
        output.append(0)
        control = 0

        for bit in range(8):
            if src >= len(data):
                break

            best_offset = 0
            best_count = 0
            max_count = min(18, len(data) - src)
            if max_count >= 3:
                window_start = max(0, src - 0x1000)
                window = data[window_start:src]
                for count in range(max_count, 2, -1):
                    match_pos = window.rfind(data[src:src + count])
                    if match_pos >= 0:
                        source_pos = window_start + match_pos
                        best_offset = (0xFEE + source_pos) & frame_mask
                        best_count = count
                        break

                if best_count == 0 and data[src:src + 3] == b"\x00\x00\x00":
                    best_offset = 0
                    best_count = 3

                if best_count and any(
                    frame[(best_offset + i) & frame_mask] != data[src + i]
                    for i in range(best_count)
                ):
                    best_count = 0

            if best_count >= 3:
                output.append(best_offset & 0xFF)
                output.append(((best_offset >> 4) & 0xF0) | ((18 - best_count) & 0x0F))
                for _ in range(best_count):
                    value = data[src]
                    frame[frame_pos & frame_mask] = value
                    frame_pos += 1
                    src += 1
            else:
                value = data[src]
                control |= 1 << bit
                output.append(value)
                frame[frame_pos & frame_mask] = value
                frame_pos += 1
                src += 1

        output[control_pos] = control

    return bytes(output)


def _lzss_compress(data):
    compressed = _lzss_compress_native(data)
    if compressed is not None:
        return compressed
    return _lzss_compress_python(data)


def _tnk_checksum(data):
    total_even = 0
    total_odd = 0
    tail = 0
    pos = 0
    size = len(data)

    if size >= 2:
        while pos < size - 1:
            total_even = (total_even + pos + data[pos] - 253 * (pos // 0xFD)) & 0xFFFFFFFF
            next_pos = pos + 1
            total_odd = (total_odd + next_pos + data[next_pos] - 253 * (next_pos // 0xFD)) & 0xFFFFFFFF
            pos += 2

    if pos < size:
        tail = (pos + data[pos] - 253 * (pos // 0xFD)) & 0xFFFFFFFF

    return (tail + total_even + total_odd) & 0xFFFFFFFF


def _read_c_string(data, offset):
    if offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end < 0:
        end = len(data)
    return data[offset:end].decode("cp932")


def _read_c_string_bytes(data, offset):
    if offset >= len(data):
        return b""
    end = data.find(b"\x00", offset)
    if end < 0:
        end = len(data)
    return data[offset:end]


def _write_csv_field(value):
    if any(ch in value for ch in b'",\r\n'):
        return b'"' + value.replace(b'"', b'""') + b'"'
    return value


def _format_csv_rows(rows):
    output = bytearray()
    for row in rows:
        if not row:
            output.extend(b"\r\n")
        elif len(row) == 1 and row[0] == b"":
            output.extend(b'""\r\n')
        else:
            output.extend(b",".join(_write_csv_field(field) for field in row))
            output.extend(b"\r\n")
    return bytes(output)


def _format_float(value):
    number = struct.unpack("<f", struct.pack("<I", value))[0]
    return f"{number:.9g}".encode("ascii")


def _value_type(op_flags):
    return op_flags & 0xFF


def _with_value_type(op_flags, value_type):
    return (op_flags & ~0xFF) | (value_type & 0xFF)


def decode_bcs(data, source_name=""):
    if data[:3] != b"TSV":
        raise ValueError("Only TSV-format BCS files are supported by this game's engine")

    unpacked_size, object_count, object_mark, parts_count, body_size = struct.unpack_from("<IIIII", data, 4)
    unpacked = _lzss_decompress(data, BCS_HEADER_SIZE, unpacked_size)

    first_size = object_count * 8
    index_size = parts_count * 8
    if len(unpacked) < first_size + index_size + 12:
        raise ValueError("BCS body is shorter than its table headers")

    rows = [
        struct.unpack_from("<II", unpacked, offset)
        for offset in range(0, first_size, 8)
    ]
    entries = [
        struct.unpack_from("<II", unpacked, first_size + offset)
        for offset in range(0, index_size, 8)
    ]

    tnk = unpacked[first_size + index_size:]
    if tnk[:3] != b"TNK":
        raise ValueError("BCS TNK string table is missing")

    expected_checksum, encrypted_size = struct.unpack_from("<II", tnk, 4)
    encrypted = tnk[12:12 + encrypted_size]
    if len(encrypted) != encrypted_size:
        raise ValueError("BCS TNK encrypted body is truncated")

    strings = _blowfish_crypt(encrypted, BCS_KEY, decrypt=True)
    actual_checksum = _tnk_checksum(strings)
    if actual_checksum != expected_checksum:
        raise ValueError(
            f"BCS TNK checksum mismatch: expected {expected_checksum:08X}, got {actual_checksum:08X}"
        )

    output_rows = []
    row_ops = []

    for count, start in rows:
        csv_row = []
        ops_row = []
        for op_flags, value in entries[start:start + count]:
            value_type = _value_type(op_flags)
            ops_row.append(op_flags)
            if value_type == 0:
                csv_row.append(b"")
            elif value_type == 1:
                csv_row.append(str(value).encode("ascii"))
            elif value_type == 2:
                csv_row.append(_format_float(value))
            elif value_type == 3:
                csv_row.append(_read_c_string_bytes(strings, value))
        output_rows.append(csv_row)
        row_ops.append(ops_row)

    op_counts = Counter(op for row in row_ops for op in row)
    string_ops = Counter({op: count for op, count in op_counts.items() if _value_type(op) == 3})
    empty_ops = Counter({op: count for op, count in op_counts.items() if _value_type(op) == 0})

    meta = {
        "version": 1,
        "format": "TSV",
        "source_name": source_name,
        "object_mark": object_mark,
        "body_size": body_size,
        "row_ops": row_ops,
        "default_string_op": string_ops.most_common(1)[0][0] if string_ops else DEFAULT_STRING_OP,
        "default_empty_op": empty_ops.most_common(1)[0][0] if empty_ops else DEFAULT_EMPTY_OP,
    }
    return _format_csv_rows(output_rows), meta


def _parse_csv(csv_bytes):
    if csv_bytes.startswith(b"\xEF\xBB\xBF"):
        csv_bytes = csv_bytes[3:]

    rows = []
    row = []
    field = bytearray()
    in_quotes = False
    field_started = False
    row_started = False
    i = 0

    while i < len(csv_bytes):
        ch = csv_bytes[i]
        if in_quotes:
            if ch == 0x22:
                if i + 1 < len(csv_bytes) and csv_bytes[i + 1] == 0x22:
                    field.append(0x22)
                    i += 2
                    continue
                in_quotes = False
            else:
                field.append(ch)
            i += 1
            continue

        if ch == 0x22 and not field_started:
            in_quotes = True
            field_started = True
            row_started = True
            i += 1
            continue

        if ch == 0x2C:
            row.append(bytes(field))
            field.clear()
            field_started = False
            row_started = True
            i += 1
            continue

        if ch in (0x0D, 0x0A):
            if row_started or field_started or field:
                row.append(bytes(field))
                rows.append(row)
            else:
                rows.append([])
            row = []
            field.clear()
            field_started = False
            row_started = False
            if ch == 0x0D and i + 1 < len(csv_bytes) and csv_bytes[i + 1] == 0x0A:
                i += 2
            else:
                i += 1
            continue

        field.append(ch)
        field_started = True
        row_started = True
        i += 1

    if in_quotes:
        raise ValueError("CSV has an unterminated quoted field")
    if row_started or field_started or field:
        row.append(bytes(field))
        rows.append(row)

    return rows


def _looks_int(value):
    if isinstance(value, bytes):
        try:
            value = value.decode("ascii")
        except UnicodeDecodeError:
            return False
    return re.fullmatch(r"[+-]?\d+", value or "") is not None


def _pack_index_value(value, op_hint, meta, string_body):
    if value == b"" or value == "":
        op = op_hint if op_hint is not None and _value_type(op_hint) == 0 else meta.get("default_empty_op", DEFAULT_EMPTY_OP)
        return op, 0

    if op_hint is not None and _value_type(op_hint) == 1 and _looks_int(value):
        return op_hint, int(value, 10) & 0xFFFFFFFF

    if op_hint is not None and _value_type(op_hint) == 2:
        number = float(value)
        packed = struct.unpack("<I", struct.pack("<f", number))[0]
        return op_hint, packed

    if op_hint is None and _looks_int(value):
        return 1, int(value, 10) & 0xFFFFFFFF

    encoded = bytes(value) + b"\x00" if isinstance(value, (bytes, bytearray)) else value.encode("cp932") + b"\x00"
    offset = len(string_body)
    string_body.extend(encoded)

    if op_hint is not None:
        op = _with_value_type(op_hint, 3)
    else:
        op = meta.get("default_string_op", DEFAULT_STRING_OP)
        op = _with_value_type(op, 3)
    return op, offset


def encode_bcs(csv_bytes, meta=None):
    meta = meta or {}
    rows = _parse_csv(csv_bytes)
    row_ops = meta.get("row_ops", [])
    object_mark = int(meta.get("object_mark") or max((len(row) for row in rows), default=0))

    first_table = bytearray()
    index_table = bytearray()
    string_body = bytearray()
    part_index = 0

    for row_index, row in enumerate(rows):
        if row_index < len(row_ops) and len(row) > len(row_ops[row_index]) and row_ops[row_index]:
            expected_cols = len(row_ops[row_index])
            row = row[:expected_cols - 1] + [b",".join(row[expected_cols - 1:])]
        first_table.extend(struct.pack("<II", len(row), part_index))
        hints = row_ops[row_index] if row_index < len(row_ops) else []
        for col_index, value in enumerate(row):
            op_hint = hints[col_index] if col_index < len(hints) else None
            op, packed_value = _pack_index_value(value, op_hint, meta, string_body)
            index_table.extend(struct.pack("<II", op & 0xFFFFFFFF, packed_value & 0xFFFFFFFF))
            part_index += 1

    original_body_size = int(meta.get("body_size") or 0)
    if original_body_size > len(string_body):
        string_body.extend(b"\x00" * (original_body_size - len(string_body)))

    checksum = _tnk_checksum(string_body)
    encrypted_strings = _blowfish_crypt(bytes(string_body), BCS_KEY, decrypt=False)
    tnk = b"TNK\x00" + struct.pack("<II", checksum, len(encrypted_strings)) + encrypted_strings
    unpacked = bytes(first_table) + bytes(index_table) + tnk

    header = b"TSV\x00" + struct.pack(
        "<IIIII",
        len(unpacked),
        len(rows),
        object_mark,
        part_index,
        len(encrypted_strings),
    )
    return header + _lzss_compress(unpacked)
