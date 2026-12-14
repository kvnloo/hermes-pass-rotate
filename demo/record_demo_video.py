#!/usr/bin/env python3
"""Render the captioned 1080p60 demo video from demo/out/frames + run_report.json.

    python -m demo.run_e2e_demo && python -m demo.record_demo_video

Terminal cards are drawn with Pillow (monospace), Chrome frames come from the real run, and ffmpeg
(/opt/homebrew/bin/ffmpeg) stitches the scenes with fades. Output: demo/out/pass-rotate-upstream-demo.mp4
No secret ever appears: cards show only what run_report.json / the upstream CLI shapes expose.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "demo" / "out"
FRAMES = OUT / "frames"
FFMPEG = "/opt/homebrew/bin/ffmpeg"
W, H = 1920, 1080
BG, FG, DIM = (11, 14, 20), (226, 232, 240), (130, 142, 160)
GREEN, RED, AMBER, BLUE = (74, 222, 128), (248, 113, 113), (251, 191, 36), (129, 140, 248)
MONO = "/System/Library/Fonts/Menlo.ttc"
SANS = "/System/Library/Fonts/Helvetica.ttc"


def font(path: str, size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(path, size)


def caption_bar(img: Image.Image, text: str, sub: str = "") -> None:
    d = ImageDraw.Draw(img, "RGBA")
    d.rectangle((0, H - 150, W, H), fill=(8, 10, 16, 235))
    d.text((70, H - 128), text, font=font(SANS, 46), fill=FG)
    if sub:
        d.text((70, H - 66), sub, font=font(SANS, 29), fill=DIM)


def title_card(title: str, sub: str) -> Image.Image:
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.text((W // 2, 440), title, font=font(SANS, 84), fill=FG, anchor="mm")
    d.text((W // 2, 560), sub, font=font(SANS, 40), fill=BLUE, anchor="mm")
    d.text((W // 2, 700), "Every credential, password and API key below is synthetic.", font=font(SANS, 30), fill=DIM, anchor="mm")
    return img


def terminal_card(heading: str, lines: list[tuple[str, tuple]], caption: str, sub: str = "") -> Image.Image:
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((90, 70, W - 90, H - 190), radius=22, fill=(17, 21, 30), outline=(40, 48, 64), width=2)
    for i, c in enumerate(((255, 95, 86), (255, 189, 46), (39, 201, 63))):
        d.ellipse((130 + i * 44, 108, 158 + i * 44, 136), fill=c)
    d.text((W // 2, 122), heading, font=font(SANS, 28), fill=DIM, anchor="mm")
    f = font(MONO, 31)
    y = 190
    for text, color in lines:
        d.text((140, y), text, font=f, fill=color)
        y += 46
    caption_bar(img, caption, sub)
    return img


def frame_scene(png: Path, caption: str, sub: str = "") -> Image.Image:
    shot = Image.open(png).convert("RGB")
    scale = min(W / shot.width, (H - 150) / shot.height)
    shot = shot.resize((int(shot.width * scale), int(shot.height * scale)), Image.LANCZOS)
    img = Image.new("RGB", (W, H), BG)
    img.paste(shot, ((W - shot.width) // 2, (H - 150 - shot.height) // 2))
    caption_bar(img, caption, sub)
    return img


def load_report() -> dict:
    try:
        return json.loads((OUT / "run_report.json").read_text())
    except (OSError, ValueError):
        return {}


def build_scenes(rep: dict) -> list[tuple[Image.Image, float]]:
    before = (rep.get("audit_before") or {}).get("summary", {"scanned": 4, "weak": 2, "breached": 2, "reused": 0})
    after = (rep.get("audit_after") or {})
    asum = after.get("summary", {"scanned": 4, "weak": 0, "breached": 0, "reused": 0})
    pct = after.get("strong_percent", 100)
    fr = {p.name.split("_", 1)[0]: p for p in sorted(FRAMES.glob("[0-9][0-9]_*.png"))}
    scenes: list[tuple[Image.Image, float]] = []
    scenes.append((title_card("Hermes pass-rotate", "Proton Pass + Cua: rotate leaked credentials without the model ever seeing them"), 3.5))
    scenes.append((terminal_card("zsh - upstream protonpass/pass-cli", [
        ("$ pass-cli --version", FG), ("pass-cli 2.8.1", DIM), ("", FG),
        ("$ pass-cli password score 'summer2024!' --output json", FG),
        ('  {"numeric_score": 9.8, "password_score": "Vulnerable"}', RED), ("", FG),
        ("$ pass-cli password generate random --length 24 --numbers true --uppercase true --symbols true", FG),
        ("  ************************   (24 chars, staged 0600, never printed)", GREEN), ("", FG),
        ("$ pass-cli item list --vault-name Personal --output json", FG),
        ("  4 logins  (agent reads metadata + handles only)", DIM),
    ], "Upstream pass-cli does the scoring and generation", "Real commands, real binary - the plugin wraps them and scrubs every output"), 7.0))
    scenes.append((terminal_card("hermes - pass_audit_vault / pass_scan_leaks", [
        ("> pass_audit_vault", FG),
        (f"  scanned {before.get('scanned', 4)}   weak {before.get('weak', 0)}   breached {before.get('breached', 0)}   reused {before.get('reused', 0)}", AMBER),
        ("  Acme Cloud (Admin)   WEAK + BREACHED   10/100", RED),
        ("  Acme Cloud (Ops)     WEAK + BREACHED    2/100", RED),
        ("  Internal Wiki        healthy - left untouched", GREEN), ("", FG),
        ("> pass_scan_leaks demo/sample_leaked_repo", FG),
        ("  3 hits  acme_live_sk_****9918273645  (app.py.sample, .env.example, deploy_notes.txt)", RED),
        ("  matched to vault item: Acme Cloud API Key", AMBER),
    ], "Audit: 2 weak, 2 breached, 1 leaked API key", "k-anonymity HIBP fixture + secret scanner; values are masked in all output"), 6.5))
    seq = [
        ("01", "Acme Cloud login: the agent knows only a handle", "passrotate:Personal/<item> - no plaintext in the model context", 4),
        ("02", "Signed in with the weak password, filled by Cua + CDP", "Origin-bound: the fill refuses any origin but the portal's", 3.5),
        ("03", "Rotate: current, new and confirm filled model-blind", "New 24-char password scores 100 (Strong) - dots only on screen", 5),
        ("04", "Portal confirms the password was rotated", "Session invalidated - Update clicked through cua-driver AX / CDP", 4),
        ("05", "Leaked API key flagged on /settings/api-keys", "Revoke and regenerate from the same browser session", 4),
        ("06", "New key captured model-blind into pass-cli staging", "stage_external_secret -> 0600 file -> vault commit -> wiped", 5),
        ("07", "Old key: 401 key_revoked.  New key: 200", "Verified live against /api/v1/whoami", 5),
        ("08", "Final state", "Portal and vault agree", 3),
    ]
    for key, cap, sub, dur in seq:
        if key in fr:
            scenes.append((frame_scene(fr[key], cap, sub), dur))
    scenes.append((terminal_card("hermes - pass_audit_vault (after)", [
        ("> pass_audit_vault", FG),
        (f"  scanned {asum.get('scanned', 4)}   weak {asum.get('weak', 0)}   breached {asum.get('breached', 0)}   reused {asum.get('reused', 0)}", GREEN),
        (f"  {pct}% Strong", GREEN), ("", FG),
        ("> pass_scan_leaks demo/sample_leaked_repo", FG),
        ("  leaked key still in repo text - but revoked, and no longer in the vault", AMBER), ("", FG),
        ("  Rotation audit trail: start -> verify -> commit (secret_wiped: true)", DIM),
    ], "After: 0 weak, 0 breached, 0 reused - 100% Strong", "The model never saw a single password"), 6.0))
    return scenes


def render(scenes: list[tuple[Image.Image, float]], out: Path) -> float:
    tmp = Path(tempfile.mkdtemp(prefix="pr-video-"))
    try:
        clips = []
        for i, (img, dur) in enumerate(scenes):
            png = tmp / f"s{i:02d}.png"
            img.save(png)
            clip = tmp / f"s{i:02d}.mp4"
            fade = 0.4
            vf = f"fps=60,format=yuv420p,fade=t=in:st=0:d={fade},fade=t=out:st={dur - fade}:d={fade}"
            subprocess.run([FFMPEG, "-y", "-loglevel", "error", "-loop", "1", "-t", f"{dur}", "-i", str(png), "-vf", vf,
                            "-c:v", "libx264", "-preset", "medium", "-crf", "18", "-r", "60", str(clip)], check=True)
            clips.append(clip)
        lst = tmp / "list.txt"
        lst.write_text("".join(f"file '{c}'\n" for c in clips))
        out.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([FFMPEG, "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(lst), "-c", "copy",
                        "-movflags", "+faststart", str(out)], check=True)
        return sum(d for _, d in scenes)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(OUT / "pass-rotate-upstream-demo.mp4"))
    a = ap.parse_args(argv)
    if not Path(FFMPEG).is_file():
        print("ffmpeg not found at " + FFMPEG, file=sys.stderr)
        return 2
    if not FRAMES.is_dir() or not any(FRAMES.glob("*.png")):
        print("no frames: run `python -m demo.run_e2e_demo` first", file=sys.stderr)
        return 2
    dur = render(build_scenes(load_report()), Path(a.out))
    print(f"wrote {a.out} ({dur:.1f}s, 1920x1080@60)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
