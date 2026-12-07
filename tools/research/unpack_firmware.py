import os
import sys
import subprocess
import tarfile
import shutil
import struct

from project_paths import PROJECT_ROOT as _PROJECT_ROOT, REFERENCE_ASSETS, legacy_output
PROJECT_ROOT = str(_PROJECT_ROOT)
FWTOOL_PATH = os.path.join(PROJECT_ROOT, "fwtool.py", "fwtool.py")
PYTHON_EXE = sys.executable
UFU_MAGIC = b'\x89\x55\x46\x55\x0d\x0a\x1a\x0a'
DAT_CHUNK_HEADER = struct.Struct('>I4s')  # big-endian payload size, then 4-byte type
DEND_CHUNK_TYPE = b'DEND'

def dat_container_size(data, start):
    """Return the byte size of the DAT container that begins at ``start``.

    The container is the 8-byte UFU magic followed by chunks, each a
    big-endian ``(size, type)`` header and ``size`` payload bytes, ending with
    the ``DEND`` chunk (the same layout ``fwtool.sony.dat.readChunks`` reads).
    The end is found by walking the chunk lengths, not by searching for the
    bytes ``DEND``: those bytes can occur by chance inside the encrypted FDAT
    payload (the ILCE-6400 2.00 updater has one 0xe1d7072 bytes into the
    container), and a byte search there truncates the container.

    Raises ValueError if the magic is absent, a chunk runs past the end of
    ``data``, or no ``DEND`` chunk is reached.
    """
    if data[start:start + len(UFU_MAGIC)] != UFU_MAGIC:
        raise ValueError(f"No UFU magic at offset {start:#x}.")
    offset = start + len(UFU_MAGIC)
    while True:
        if offset + DAT_CHUNK_HEADER.size > len(data):
            raise ValueError(f"DAT chunk header at offset {offset:#x} runs past the end of the file "
                             "before a DEND chunk.")
        size, chunk_type = DAT_CHUNK_HEADER.unpack_from(data, offset)
        offset += DAT_CHUNK_HEADER.size + size
        if offset > len(data):
            raise ValueError(f"DAT chunk {chunk_type!r} ({size:,} bytes) runs past the end of the file.")
        if chunk_type == DEND_CHUNK_TYPE:
            return offset - start

def extract_dat_from_exe(exe_path, out_dat_path):
    print(f"[*] Searching for Sony UFU header in: {os.path.basename(exe_path)}...")
    with open(exe_path, 'rb') as f:
        data = f.read()
    
    idx = data.find(UFU_MAGIC)
    if idx == -1:
        raise ValueError("Sony UFU signature (\\x89UFU\\r\\n\\x1a\\n) not found in executable.")
    
    print(f"[+] UFU header found at offset: {hex(idx)}")
    
    dat_size = dat_container_size(data, idx)

    print(f"[*] Extracting DAT container ({dat_size:,} bytes) -> {out_dat_path}...")
    with open(out_dat_path, 'wb') as out_f:
        out_f.write(data[idx:idx + dat_size])
    print("[+] DAT file successfully extracted.")

def unpack(input_file, output_dir=None):
    if not os.path.exists(input_file):
        print(f"[-] Error: File '{input_file}' does not exist.")
        return

    base_name = os.path.splitext(os.path.basename(input_file))[0]
    if output_dir is None:
        output_dir = os.path.join(PROJECT_ROOT, "firmware", f"extracted_{base_name}")

    os.makedirs(output_dir, exist_ok=True)
    print("=" * 60)
    print(" SONY a6400 FIRMWARE UNPACKER & STATIC ANALYSIS TOOL")
    print("=" * 60)
    print(f"[*] Input file: {input_file} ({os.path.getsize(input_file):,} bytes)")

    target_dat = input_file
    if input_file.lower().endswith('.exe'):
        extracted_dat = os.path.join(output_dir, "firmware_extracted.dat")
        extract_dat_from_exe(input_file, extracted_dat)
        target_dat = extracted_dat

    print(f"[*] Output directory: {output_dir}")
    print("[*] Running decryption (CXD90045 AES-CBC) and unpacking via fwtool.py...")

    cmd = [PYTHON_EXE, FWTOOL_PATH, "unpack", "-f", target_dat, "-o", output_dir]
    res = subprocess.run(cmd)

    if res.returncode == 0:
        print("\n[+] Firmware unpacked and decrypted successfully!")
        print("\n[DONE] All files, partitions, and scripts have been extracted.")
    else:
        print("\n[-] fwtool.py reported an error during unpacking.")

if __name__ == '__main__':
    if len(sys.argv) > 1:
        target = sys.argv[1]
    else:
        candidates = []
        for f in os.listdir(os.path.join(PROJECT_ROOT, "firmware")):
            if f.lower().endswith(('.exe', '.dat', '.dmg')):
                candidates.append(os.path.join(PROJECT_ROOT, "firmware", f))
        
        if candidates:
            target = candidates[0]
            print(f"[*] Auto-detected firmware file: {target}")
        else:
            print("Usage: python -m tools.research.unpack_firmware <path_to_Update_ILCE6400V200.exe>")
            sys.exit(0)

    unpack(target)
