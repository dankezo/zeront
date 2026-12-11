#!/usr/bin/env python3
"""Generate Zeront brand assets: favicon set + OG image.
Brand mark (11/12/2026): radar rings + sweep + mirrored Z cut through
the centre, green on green-black, one red blip. Small sizes use a
simplified mark (one ring, bolder Z) so the Z survives at 16px."""
from PIL import Image, ImageDraw, ImageFont
from pathlib import Path
import os
import argparse

ROOT = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--english-only", action="store_true", help="update only the English share image")
args = parser.parse_args()
BG = (7, 18, 13)
BRIGHT = (110, 231, 168)
GREEN = (47, 191, 113)
GREEN_DIM = (31, 122, 74)
RED = (230, 57, 70)
TXT = (233, 239, 245)
MUT = (157, 178, 198)

def mark(size, simple=False):
    """Radar + mirrored-Z mark. simple=True for <=48px."""
    import math as _m
    SS = 4; S = size * SS; u = S / 1024
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img, "RGBA")
    d.rounded_rectangle([0, 0, S - 1, S - 1], radius=int(200 * u), fill=BG + (255,))
    cx = cy = S / 2
    if simple:
        d.ellipse([cx - 392*u, cy - 392*u, cx + 392*u, cy + 392*u],
                  outline=GREEN_DIM + (255,), width=max(1, int(64 * u)))
        pts = [(712*u, 300*u), (312*u, 300*u), (712*u, 724*u), (312*u, 724*u)]
        d.line(pts, fill=BRIGHT + (255,), width=int(138 * u), joint="curve")
    else:
        d.pieslice([cx - 400*u, cy - 400*u, cx + 400*u, cy + 400*u],
                   start=-40, end=2, fill=GREEN + (52,))
        for r, w, col in [(400, 24, GREEN_DIM), (292, 24, GREEN_DIM), (184, 24, GREEN)]:
            d.ellipse([cx - r*u, cy - r*u, cx + r*u, cy + r*u],
                      outline=col + (255,), width=max(1, int(w * u)))
        # mirrored Z: top bar right-to-left, diagonal top-left to
        # bottom-right, bottom bar right-to-left; dark halo cuts rings
        pts = [(688*u, 332*u), (336*u, 332*u), (688*u, 692*u), (336*u, 692*u)]
        d.line(pts, fill=BG + (255,), width=int(146 * u), joint="curve")
        d.line(pts, fill=BRIGHT + (255,), width=int(94 * u), joint="curve")
        bx = cx + 400*u*_m.cos(_m.radians(-52)); by = cy + 400*u*_m.sin(_m.radians(-52))
        d.ellipse([bx - 58*u, by - 58*u, bx + 58*u, by + 58*u], fill=RED + (255,))
        d.ellipse([bx - 24*u, by - 24*u, bx + 24*u, by + 24*u], fill=(255, 255, 255, 255))
    return img.resize((size, size), Image.LANCZOS)

img = mark(1024)
if not args.english_only:
    img.resize((512, 512), Image.LANCZOS).save(ROOT / "icon-512.png")
    img.resize((192, 192), Image.LANCZOS).save(ROOT / "icon-192.png")
    img.resize((180, 180), Image.LANCZOS).save(ROOT / "apple-touch-icon.png")
    # favicon.ico: simplified mark per size for legibility
    ico = mark(48, simple=True)
    ico.save(ROOT / "favicon.ico", sizes=[(16, 16), (32, 32), (48, 48)])
    # extension icons
    ext = ROOT / "extension-v02" / "icons"
    for sz in (16, 32, 48):
        mark(sz, simple=True).save(ext / f"icon{sz}.png")
    mark(128).save(ext / "icon128.png")

svg = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">
<rect width="1024" height="1024" rx="200" fill="#07120d"/>
<path d="M512 512 L912 512 A400 400 0 0 0 818 255 Z" fill="#2fbf71" opacity="0.2"/>
<circle cx="512" cy="512" r="400" fill="none" stroke="#1f7a4a" stroke-width="24"/>
<circle cx="512" cy="512" r="292" fill="none" stroke="#1f7a4a" stroke-width="24"/>
<circle cx="512" cy="512" r="184" fill="none" stroke="#2fbf71" stroke-width="24"/>
<path d="M688 332 H336 L688 692 H336" fill="none" stroke="#07120d" stroke-width="146" stroke-linejoin="round"/>
<path d="M688 332 H336 L688 692 H336" fill="none" stroke="#6ee7a8" stroke-width="94" stroke-linejoin="round"/>
<circle cx="758" cy="197" r="58" fill="#e63946"/>
<circle cx="758" cy="197" r="24" fill="#ffffff"/>
</svg>
"""
if not args.english_only:
    (ROOT / "favicon.svg").write_text(svg, encoding="utf-8")

# OG image 1200x630
W, H = 1200, 630
og = Image.new("RGB", (W, H), BG)
od = ImageDraw.Draw(og, "RGBA")
# radar rings on the right
rcx, rcy = 950, 315
for r, w, col in [(250, 5, GREEN_DIM), (175, 5, GREEN_DIM), (100, 5, GREEN)]:
    od.ellipse([rcx - r, rcy - r, rcx + r, rcy + r], outline=col, width=w)
od.pieslice([rcx - 250, rcy - 250, rcx + 250, rcy + 250], start=-38, end=0, fill=(47, 191, 113, 40))
_z = [(rcx + 110, rcy - 112), (rcx - 110, rcy - 112), (rcx + 110, rcy + 112), (rcx - 110, rcy + 112)]
od.line(_z, fill=BG, width=76, joint="curve")
od.line(_z, fill=BRIGHT, width=48, joint="curve")
od.ellipse([rcx + 130, rcy - 190, rcx + 162, rcy - 158], fill=RED)
od.ellipse([rcx - 60, rcy + 70, rcx - 36, rcy + 94], fill=RED)
def share_font(names, size):
    fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    for name in names:
        for candidate in (Path("/usr/share/fonts/truetype/dejavu") / name, fonts / name):
            if candidate.is_file():
                return ImageFont.truetype(str(candidate), size)
    raise FileNotFoundError(f"None of the share-card fonts are available: {names}")

f_big = share_font(("DejaVuSans-Bold.ttf", "segoeuib.ttf"), 92)
f_mid = share_font(("DejaVuSans.ttf", "segoeui.ttf"), 40)
f_small = share_font(("DejaVuSansMono.ttf", "consola.ttf"), 30)
og_en = og.copy()
od.text((70, 150), "ZERONT", font=f_big, fill=TXT)
od.text((72, 268), "Radar lỗ hổng bảo mật", font=f_mid, fill=GREEN)
od.text((72, 330), "Lỗi đang bị khai thác thật trên thế giới,", font=f_mid, fill=MUT)
od.text((72, 382), "đối chiếu dữ liệu quét tại Việt Nam.", font=f_mid, fill=MUT)
od.text((72, 500), "zeront.dannyphan.me", font=f_small, fill=MUT)
if not args.english_only:
    og.save(ROOT / "og-image.png")

en = ImageDraw.Draw(og_en)
en.text((70, 150), "ZERONT", font=f_big, fill=TXT)
en.text((72, 268), "Vulnerability radar", font=f_mid, fill=GREEN)
en.text((72, 330), "CISA KEV & patch prioritization", font=f_mid, fill=MUT)
en.text((72, 382), "Aggregate impact in Vietnam", font=f_mid, fill=MUT)
en.text((72, 500), "zeront.dannyphan.me", font=f_small, fill=MUT)
en_dir = ROOT / "en"
en_dir.mkdir(exist_ok=True)
og_en.save(en_dir / "og-image.png")
outputs = [en_dir / "og-image.png"]
if not args.english_only:
    outputs += [ROOT / name for name in ("favicon.svg", "favicon.ico", "apple-touch-icon.png", "icon-192.png", "icon-512.png", "og-image.png")]
print("assets written:", [str(path.relative_to(ROOT)) for path in outputs])
