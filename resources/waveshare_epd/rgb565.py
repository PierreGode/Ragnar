"""Pack a picture as big-endian RGB565, the way the SPI LCD panels want it."""
from PIL import Image, ImageChops

# Red and the top of green make the high byte; the rest of green and blue the low.
_HIGH_R = [v & 0xF8 for v in range(256)]
_HIGH_G = [v >> 5 for v in range(256)]
_LOW_G = [(v & 0x1C) << 3 for v in range(256)]
_LOW_B = [v >> 3 for v in range(256)]


def pack(img, swap_red_blue=False):
    """RGB image -> bytes. Pillow does the work: a Python loop over the pixels
    took ~60 ms for a 128x128 frame on a Pi Zero 2 W."""
    r, g, b = img.split()
    if swap_red_blue:
        r, b = b, r
    high = ImageChops.add(r.point(_HIGH_R), g.point(_HIGH_G))
    low = ImageChops.add(g.point(_LOW_G), b.point(_LOW_B))
    return Image.merge('LA', (high, low)).tobytes()
