import os
import sys
import struct
import zlib
import json
import time
import argparse
from Crypto.Cipher import Blowfish
from util import bcs_codec

def encrypt_blowfish(data, key):
    cipher = Blowfish.new(key, Blowfish.MODE_ECB)
    length = len(data) & ~7
    result = bytearray(len(data))
    
    for i in range(0, length, 8):
        block = data[i:i+8]
        v1, v2 = struct.unpack('<II', block)
        be_block = struct.pack('>II', v1, v2)
        
        enc_be_block = cipher.encrypt(be_block)
        
        dv1, dv2 = struct.unpack('>II', enc_be_block)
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

def load_archive_info(folder):
    info_path = os.path.join(folder, "archive_info.txt")
    if not os.path.exists(info_path):
        print(f"Error: {info_path} not found. Cannot determine Version/Seed.")
        sys.exit(1)
        
    version = "1.10"
    seed = 0
    with open(info_path, "r") as f:
        for line in f:
            if line.startswith("Archive Version:"):
                version = line.split(":")[1].strip()
            elif line.startswith("Archive Seed:"):
                seed = int(line.split(":")[1].strip())
    return version, seed

def load_meta(folder):
    meta_path = os.path.join(folder, "_meta.json")
    if not os.path.exists(meta_path):
        return {}
    with open(meta_path, "r", encoding="utf-8") as f:
        meta_list = json.load(f)
        return {m['hash']: m for m in meta_list}

def windows_filetime_now():
    """Return the current UTC time as a Windows FILETIME integer."""
    return int((time.time() + 11644473600) * 10000000)

def _norm_path(path):
    return path.replace("\\", "/").lower()

def _bcs_plain_maps(input_folder, meta_dict):
    plain_to_hash = {}
    original_to_plain = {}
    for meta in meta_dict.values():
        if not meta.get("bcs_decrypted"):
            continue
        plain_name = meta.get("bcs_plain_name")
        if not plain_name:
            continue
        plain_key = _norm_path(plain_name)
        plain_to_hash[plain_key] = int(meta["hash"], 16)
        original_to_plain[_norm_path(meta["name"])] = plain_key
    return plain_to_hash, original_to_plain

def pack_tac(input_folder, output_archive, bcs_mode="raw"):
    version_str, arc_seed = load_archive_info(input_folder)
    print(f"Packing with Version: {version_str}, Seed: {arc_seed}")
    
    if version_str == "1.00":
        index_offset = 0x24
    elif version_str == "1.10":
        index_offset = 0x2C
    elif version_str == "1.20":
        index_offset = 0x30
    else:
        print(f"Error: Unsupported version {version_str}.")
        sys.exit(1)

    meta_dict = load_meta(input_folder)
    bcs_plain_to_hash, bcs_original_to_plain = _bcs_plain_maps(input_folder, meta_dict)
    files = []
    seen_hashes = set()

    for root, _, filenames in os.walk(input_folder):
        for name in filenames:
            if name in ["archive_info.txt", "_meta.json"]:
                continue
                
            rel_path = os.path.relpath(os.path.join(root, name), input_folder).replace("\\", "/") 
            rel_key = _norm_path(rel_path)

            if bcs_mode == "encrypt" and rel_key in bcs_original_to_plain:
                plain_path = os.path.join(input_folder, bcs_original_to_plain[rel_key])
                if os.path.exists(plain_path):
                    continue
            
            try:
                if bcs_mode == "encrypt" and rel_key in bcs_plain_to_hash:
                    full_hash = bcs_plain_to_hash[rel_key]
                elif len(name) == 16:
                    full_hash = int(name, 16)
                else:
                    full_hash = hash_from_ascii_string(rel_path, arc_seed)
            except ValueError:
                full_hash = hash_from_ascii_string(rel_path, arc_seed)

            if full_hash in seen_hashes:
                print(f"Skipping duplicate hash {full_hash:016X} from {rel_path}")
                continue
            seen_hashes.add(full_hash)
            
            b_hash = full_hash & 0xFFFF
            e_hash = (full_hash >> 16) & 0xFFFFFFFFFFFFFFFF
            
            files.append({
                'path': os.path.join(input_folder, rel_path),
                'rel_path': rel_path,
                'full_hash': full_hash,
                'b_hash': b_hash,
                'e_hash': e_hash
            })

    buckets_map = {}
    for f in files:
        buckets_map.setdefault(f['b_hash'], []).append(f)
        
    bucket_count = len(buckets_map)
    count = len(files)
    
    sorted_b_hashes = sorted(buckets_map.keys())
    
    index_bucket_data = bytearray()
    ordered_files = []
    current_entry_index = 0

    for b_hash in sorted_b_hashes:
        b_files = buckets_map[b_hash]
        b_count = len(b_files)
        index_bucket_data += struct.pack('<HHi', b_hash, b_count, current_entry_index)
        
        current_entry_index += b_count
        ordered_files.extend(b_files)

    file_data_blocks = []
    index_entry_data = bytearray()
    current_file_offset = 0
    data_crc = 0
    
    for f in ordered_files:
        hex_hash_str = f"{f['full_hash']:016X}"
        meta = meta_dict.get(hex_hash_str)
        
        is_packed = int(meta['is_packed']) if meta else 0
        orig_name = meta['name'] if meta else f['rel_path']
        ext = os.path.splitext(orig_name)[1].lower()

        with open(f['path'], 'rb') as fp:
            data = fp.read()

        if bcs_mode == "encrypt" and meta and meta.get("bcs_decrypted"):
            try:
                data = bcs_codec.encode_bcs(data, meta.get("bcs_meta"))
            except Exception as e:
                print(f"Error: failed to encrypt BCS CSV {f['rel_path']} for {orig_name}: {e}")
                sys.exit(1)
            
        unpacked_size = len(data)
        key = f"{f['full_hash']}_tlib_secure_".encode('ascii')

        if is_packed:
            final_data = zlib.compress(data, level=zlib.Z_BEST_COMPRESSION)
            size = len(final_data)
            index_size_field = unpacked_size
        else:
            is_image = False
            is_af = ext == '.af'
            
            if ext in ['.png', '.jpg', '.jpeg', '.bmp', '.webp']:
                is_image = True
            elif ext == '':
                # Peek the first 12 bytes to determine if it's an image
                if is_image_magic(data[:12]):
                    is_image = True

            if is_image and not is_af:
                enc_size = min(10240, unpacked_size)
                index_size_field = 10240
            else:
                enc_size = unpacked_size
                index_size_field = enc_size

            if meta and len(orig_name) == 16:
                # For hash-only names, the archive index value from the
                # original file is the safest encrypted-prefix length.
                index_size_field = int(meta['unpacked_size'])
                enc_size = min(index_size_field, unpacked_size)
                
            header = data[:enc_size]
            rest = data[enc_size:]
            
            enc_header = encrypt_blowfish(header, key)
            final_data = enc_header + rest
            size = len(final_data)
        
        index_entry_data += struct.pack('<QiIII', f['e_hash'], is_packed, index_size_field, current_file_offset, size)
        
        file_data_blocks.append(final_data)
        current_file_offset += size
        data_crc = zlib.crc32(final_data, data_crc)

    unpacked_index = index_bucket_data + index_entry_data
    compressed_index = zlib.compress(unpacked_index, level=zlib.Z_BEST_COMPRESSION)

    index_key = b"TLibArchiveData"
    encrypted_index = encrypt_blowfish(compressed_index, index_key)
    index_size = len(encrypted_index)
    data_crc &= 0xFFFFFFFF
    
    header = bytearray(index_offset)
    struct.pack_into('<4s4s', header, 0, b'TArc', version_str.encode('ascii'))
    struct.pack_into('<Q', header, 0x0C, windows_filetime_now())
    struct.pack_into('<IIII', header, 0x14, count, bucket_count, index_size, arc_seed)
    if version_str in ("1.10", "1.20"):
        struct.pack_into('<II', header, 0x24, index_offset, data_crc)
    
    with open(output_archive, 'wb') as out_f:
        out_f.write(header)
        out_f.write(encrypted_index)
        for data_block in file_data_blocks:
            out_f.write(data_block)
            
    print(f"Successfully packed {count} files into {output_archive}")

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Pack a TAC archive.")
    parser.add_argument("input_folder")
    parser.add_argument("output_archive")
    parser.add_argument(
        "--bcs",
        choices=["raw", "encrypt"],
        default="raw",
        help="Pack files as-is or encrypt CSV back to BCS.",
    )
    args = parser.parse_args()

    pack_tac(args.input_folder, args.output_archive, args.bcs)