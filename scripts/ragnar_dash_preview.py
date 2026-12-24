#!/usr/bin/env python3
"""Render the MPI3501 fb0 dashboard pages to PNG without the Pi.

Every page (Dashboard, Network, System) in both orientations (landscape
480x320 and portrait 320x480), with sample stats, plus the shutdown frame.
Uses the same renderer the Pi runs (ragnar_fb_extras.py), so what you see
here is what the glass shows.

    python3 -m venv .venv && .venv/bin/pip install pillow
    .venv/bin/python scripts/ragnar_dash_preview.py --assets ~/ragnar-work/assets --out /tmp/previews

--assets is a folder holding Ragnar's resources/fonts and resources/images
(a Ragnar checkout, or `scp`/tar them from the Pi). Without it the preview
still renders, with Pillow's default font and no icons/avatar.
--fetch user@host copies just those assets from the Pi into --assets first.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
for cand in (
    os.path.join(HERE, "..", "configs", "ragnar"),  # ops: sbc/rpi-ragnar/scripts -> configs/ragnar
    os.path.join(HERE, ".."),                         # Pi: ~/Ragnar/scripts -> ~/Ragnar
    HERE,
):
    if os.path.exists(os.path.join(cand, "ragnar_fb_extras.py")):
        sys.path.insert(0, os.path.abspath(cand))
        break

from PIL import Image, ImageDraw  # noqa: E402

import ragnar_fb_extras as fx  # noqa: E402

ASSET_PATHS = (
    "resources/fonts",
    "resources/images/static",
    "resources/images/status/woman/color/idle_laptop_wink_r.png",
)


def fetch_assets(host, dest, ragnar_dir="/home/ragnar/Ragnar"):
    os.makedirs(dest, exist_ok=True)
    tar = subprocess.Popen(
        ["ssh", "-o", "BatchMode=yes", host, f"cd {ragnar_dir} && tar czf - " + " ".join(ASSET_PATHS)],
        stdout=subprocess.PIPE,
    )
    subprocess.run(["tar", "xzf", "-", "-C", dest], stdin=tar.stdout, check=True)
    tar.wait()


def render_all(out_dir, assets=None, stats=None, network=None, system=None, header=None):
    os.makedirs(out_dir, exist_ok=True)
    shared = fx.StubShared(assets_root=assets, **(stats or {}))
    disp = fx.StubDisplay(shared)
    facts = {
        "network": network or fx.SAMPLE_NETWORK,
        "system": system or fx.SAMPLE_SYSTEM,
        "header": fx.SAMPLE_HEADER if header is None else header,
    }

    class _Facts:
        def get(self, name):
            return facts[name]

    written = []
    for rot, tag in ((0, "landscape"), (90, "portrait")):
        W, H = fx.canvas_size(rot)
        for page in fx.PAGES:
            img = Image.new("RGB", (W, H), fx.COLORS["bg"])
            fx.render_page(disp, page, img, ImageDraw.Draw(img), W, H, facts_cache=_Facts())
            path = os.path.join(out_dir, f"{fx.PAGES.index(page) + 1}-{page}-{tag}.png")
            img.save(path)
            written.append(path)
    stop = fx.render_stopped_frame(fx.LANDSCAPE, fontdir=shared.fontdir or None)
    path = os.path.join(out_dir, "9-stopped-landscape.png")
    stop.save(path)
    written.append(path)
    return written


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--assets", default=os.environ.get("RAGNAR_ASSETS"), help="folder with resources/fonts + images")
    ap.add_argument("--out", default="ragnar-previews", help="output folder for PNGs")
    ap.add_argument("--fetch", metavar="USER@HOST", help="copy fonts/icons from the Pi into --assets first")
    ap.add_argument("--status", default=None, help="sample status, e.g. SSHBruteforce")
    ap.add_argument("--no-battery", action="store_true", help="preview the header without a battery (this Pi has none)")
    ap.add_argument("--says", default=None, help="sample speech bubble text")
    args = ap.parse_args(argv)
    if args.fetch:
        if not args.assets:
            ap.error("--fetch needs --assets")
        fetch_assets(args.fetch, args.assets)
    stats = {}
    if args.status:
        stats["ragnarorch_status"] = args.status
    if args.says:
        stats["ragnarsays"] = args.says
    header = dict(fx.SAMPLE_HEADER, battery_pct=None) if args.no_battery else None
    for p in render_all(args.out, assets=args.assets, stats=stats, header=header):
        print(p)


if __name__ == "__main__":
    main()
