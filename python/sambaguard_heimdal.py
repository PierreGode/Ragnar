#!/usr/bin/env python3
"""Decode one PA-FX-FAST-REQUEST with the real Heimdal ASN.1 library and print the
verdict. Run as a child process, because the library under test is the one with
CVE-2022-44640 in it and a malformed value can take the process down - which is
itself the strongest possible confirmation that a value is the attack shape.

Usage: sambaguard_heimdal.py <libdir> <hex>
"""
import ctypes
import sys


def main():
    libdir, data = sys.argv[1], bytes.fromhex(sys.argv[2])
    ctypes.CDLL(libdir + "/libroken.so.18", mode=ctypes.RTLD_GLOBAL)
    asn1 = ctypes.CDLL(libdir + "/libasn1.so.8", mode=ctypes.RTLD_GLOBAL)
    fn = asn1.decode_PA_FX_FAST_REQUEST
    fn.restype = ctypes.c_int
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p,
                   ctypes.POINTER(ctypes.c_size_t)]
    out = ctypes.create_string_buffer(8192)
    used = ctypes.c_size_t(0)
    rc = fn(data, len(data), ctypes.byref(out), ctypes.byref(used))
    print("ok" if rc == 0 else "malformed", used.value)
    return 0


if __name__ == "__main__":
    sys.exit(main())
