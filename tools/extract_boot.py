#!/usr/bin/env python3
"""Extract kernel/ramdisk from an Android boot image (header v0-v2)."""
import struct, sys, pathlib

def unpack(path):
    data = pathlib.Path(path).read_bytes()
    assert data[:8] == b"ANDROID!", "not a boot image"
    (kernel_size, kernel_addr, ramdisk_size, ramdisk_addr,
     second_size, second_addr, tags_addr, page_size,
     header_version, os_version) = struct.unpack("<10I", data[8:48])
    name = data[48:64].split(b"\0")[0].decode(errors="replace")
    cmdline = data[64:576].split(b"\0")[0].decode(errors="replace")
    print(f"kernel_size={kernel_size} kernel_addr=0x{kernel_addr:08x}")
    print(f"ramdisk_size={ramdisk_size} ramdisk_addr=0x{ramdisk_addr:08x}")
    print(f"second_size={second_size} page_size={page_size} header_version={header_version}")
    print(f"name={name!r} cmdline={cmdline!r}")
    off = page_size
    def dump(sz, fname):
        nonlocal off
        blob = data[off:off+sz]
        pathlib.Path(fname).write_bytes(blob)
        print(f"  wrote {fname} ({sz} bytes) magic={blob[:8].hex()}")
        off += ((sz + page_size - 1) // page_size) * page_size
    dump(kernel_size, "kernel.img")
    if ramdisk_size: dump(ramdisk_size, "ramdisk.img")
    if second_size: dump(second_size, "second.img")
    # recovery dtbo / dtb may follow (header v1+)
    if header_version >= 1 and off < len(data):
        recovery_dtbo_size = struct.unpack("<I", data[1632:1636])[0] if len(data)>1636 else 0
    return kernel_size

if __name__ == "__main__":
    unpack(sys.argv[1] if len(sys.argv)>1 else "boot.img")