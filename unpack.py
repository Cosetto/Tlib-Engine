import os
import sys
import struct
import zlib
import json
import argparse
from Crypto.Cipher import Blowfish
from util import bcs_codec

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
UTIL_DIR = os.path.join(SCRIPT_DIR, "util")
DEFAULT_LIST_PATH = os.path.join(UTIL_DIR, "tanuki.lst")
if UTIL_DIR not in sys.path:
    sys.path.insert(0, UTIL_DIR)

def decrypt_blowfish(data, key):
    cipher = Blowfish.new(key, Blowfish.MODE_ECB)
    length = len(data) & ~7
    result = bytearray(len(data))
    
    for i in range(0, length, 8):
        block = data[i:i+8]
        v1, v2 = struct.unpack('<II', block)
        be_block = struct.pack('>II', v1, v2)
        
        dec_be_block = cipher.decrypt(be_block)
        
        dv1, dv2 = struct.unpack('>II', dec_be_block)
        result[i:i+8] = struct.pack('<II', dv1, dv2)
        
    result[length:] = data[length:]
    return bytes(result)

def hash_from_ascii_string(s, seed):
    h = 0
    for char in s:
        h = (ord(char.upper()) + 0x19919 * h + seed) & 0xFFFFFFFFFFFFFFFF
    return h

def is_image_magic(magic):
    if magic.startswith(b'\x89PNG\r\n\x1a\n'): return True
    if magic.startswith(b'\xff\xd8\xff'): return True
    if magic.startswith(b'BM'): return True
    if magic.startswith(b'RIFF') and magic[8:12] == b'WEBP': return True
    return False

def _bcs_plain_name(name):
    root, ext = os.path.splitext(name)
    if ext.lower() == ".bcs":
        return root + ".csv"
    return name + ".csv"

def unpack_tac(arc_path, out_dir, list_path=None, bcs_mode="raw"):
    if not os.path.exists(arc_path):
        print(f"Error: Archive '{arc_path}' not found.")
        return

    os.makedirs(out_dir, exist_ok=True)
    meta_data = []
    
    name_map = {}
    list_path = list_path or DEFAULT_LIST_PATH
    if list_path and os.path.exists(list_path):
        with open(list_path, 'r', encoding='utf-8') as f:
            for line in f:
                name = line.strip()
                if name:
                    name_map[name] = None 
    elif list_path:
        print(f"Warning: name list '{list_path}' not found; extracting unknown names as hashes.")

    with open(arc_path, 'rb') as f:
        header = f.read(0x34)
        if header[:4] != b'TArc':
            print("Error: Invalid signature. Not a TAC archive.")
            return

        version_str = header[4:8].decode('ascii')
        if version_str == "1.00": version = 100
        elif version_str == "1.10": version = 110
        elif version_str == "1.20": version = 120
        else:
            print(f"Error: Unsupported version {version_str}.")
            return

        count, bucket_count, index_size, arc_seed = struct.unpack_from('<IIII', header, 0x14)
        
        hashed_name_map = {}
        for name in name_map.keys():
            hashed_name_map[hash_from_ascii_string(name, arc_seed)] = name

        if version == 100: index_offset = 0x24
        elif version == 110: index_offset = 0x2C
        elif version == 120: index_offset = 0x30 + struct.unpack_from('<I', header, 0x2C)[0]

        base_offset = index_offset + index_size

        print(f"TAC Version: {version_str}")
        print(f"Total files: {count}")
        print(f"Archive seed: {arc_seed}")
        
        info_txt_path = os.path.join(out_dir, "archive_info.txt")
        with open(info_txt_path, "w") as info_f:
            info_f.write(f"Archive Version: {version_str}\n")
            info_f.write(f"Archive Seed: {arc_seed}\n")

        f.seek(index_offset)
        packed_index = f.read(index_size)
        index_key = b"TLibArchiveData"
        
        decrypted_index = decrypt_blowfish(packed_index, index_key)
        unpacked_index = zlib.decompress(decrypted_index)

        idx_ptr = 0
        buckets = []
        for _ in range(bucket_count):
            b_hash, b_count, b_index = struct.unpack_from('<HHi', unpacked_index, idx_ptr)
            idx_ptr += 8
            buckets.append((b_hash, b_count, b_index))

        dir_entries = []
        for _ in range(count):
            e_hash, e_ispacked, e_unpsize, e_offset, e_size = struct.unpack_from('<QiIII', unpacked_index, idx_ptr)
            idx_ptr += 24
            e_offset += base_offset
            dir_entries.append({
                'hash': e_hash,
                'is_packed': e_ispacked != 0,
                'unpacked_size': e_unpsize,
                'offset': e_offset,
                'size': e_size
            })

        for b_hash, b_count, b_index in buckets:
            for i in range(b_count):
                entry = dir_entries[b_index + i]
                entry['hash'] = ((entry['hash'] << 16) | b_hash) & 0xFFFFFFFFFFFFFFFF
                
                filename = hashed_name_map.get(entry['hash'])
                if filename:
                    entry['name'] = filename
                    is_known = True
                else:
                    entry['name'] = f"{entry['hash']:016X}"
                    is_known = False

                print(f"Extracting: {entry['name']} ...")

                f.seek(entry['offset'])
                data = f.read(entry['size'])

                if entry['is_packed']:
                    try:
                        out_data = zlib.decompress(data)
                    except zlib.error as e:
                        print(f" ZLib Error on {entry['name']}: {e}")
                        continue
                else:
                    entry['key'] = f"{entry['hash']}_tlib_secure_".encode('ascii')
                    is_image = False
                    is_af = is_known and filename.lower().endswith('.af')
                    
                    if is_known:
                        ext = os.path.splitext(filename)[1].lower()
                        if ext in ['.png', '.jpg', '.jpeg', '.bmp', '.webp']:
                            is_image = True
                    else:
                        magic_enc = data[:8]
                        if len(magic_enc) == 8:
                            magic_dec = decrypt_blowfish(magic_enc, entry['key'])
                            is_image = is_image_magic(magic_dec)

                    if is_image and not is_af:
                        enc_size = min(10240, entry['size'])
                    else:
                        enc_size = entry['size']

                    header = data[:enc_size]
                    rest = data[enc_size:]
                    
                    dec_header = decrypt_blowfish(header, entry['key'])
                    out_data = dec_header + rest

                meta_entry = {
                    'hash': f"{entry['hash']:016X}",
                    'name': entry['name'],
                    'is_packed': 1 if entry['is_packed'] else 0,
                    'unpacked_size': entry['unpacked_size']
                }
                out_name = entry['name']

                if bcs_mode == "decrypt" and bcs_codec.is_bcs(out_data):
                    try:
                        out_data, bcs_meta = bcs_codec.decode_bcs(out_data, entry['name'])
                        out_name = _bcs_plain_name(entry['name'])
                        meta_entry['bcs_decrypted'] = 1
                        meta_entry['bcs_plain_name'] = out_name
                        meta_entry['bcs_meta'] = bcs_meta
                    except Exception as e:
                        print(f" BCS decode skipped for {entry['name']}: {e}")

                meta_data.append(meta_entry)

                out_path = os.path.join(out_dir, out_name)
                os.makedirs(os.path.dirname(out_path), exist_ok=True)
                with open(out_path, 'wb') as out_f:
                    out_f.write(out_data)

    meta_path = os.path.join(out_dir, "_meta.json")
    with open(meta_path, "w", encoding="utf-8") as mf:
        json.dump(meta_data, mf, indent=2)

    print("\nExtraction complete.")

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Unpack a TAC archive.")
    parser.add_argument("archive")
    parser.add_argument("output_folder")
    parser.add_argument("-l", "--list", dest="list_path")
    parser.add_argument(
        "--bcs",
        choices=["raw", "decrypt"],
        default="raw",
        help="Keep BCS files raw or decrypt TSV-format BCS scripts to CSV.",
    )
    args = parser.parse_args()

    unpack_tac(args.archive, args.output_folder, args.list_path, args.bcs)