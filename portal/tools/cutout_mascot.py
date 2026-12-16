#!/usr/bin/env python3
"""Cut the guardIAn mascot out of the official reference renders.

Outputs transparent PNG layers under portal/web/assets/mascot/.
The shield is a separate full-canvas layer so it can move without
leaving a hole: the body layer has the shield area filled with the
surrounding clay orange.

Usage:
  python3 portal/tools/cutout_mascot.py /path/to/assets
"""

from __future__ import annotations

import json
import sys
from collections import deque
from pathlib import Path

from PIL import Image, ImageFilter

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "web" / "assets" / "mascot"

# Official reference files, in the order they were supplied.
NAMES = {
    "turnaround": "01c59877cd573656d1521b09ed6c37b0be24a5f04a5d76264c21d9d1a814c4f4.png",
    "face": "43b8dc9b997bd6686932f3872704aef96fc3f1af4629650140cd784e4c1dfe4f.png",
    "stand": "349992e6ba58b2d74ad735c271d6440059413a7c8a23cb893487395271111510.png",
    "deflect": "af454423fc6b521885f03d1884a34b098b30891d4b2a179ec70c1fdf8d977559.png",
    "laptop": "96cfcca81fe4a5d4ed5ce4d070297d92bf9410e1c099ba9709da83edf9b4322d.png",
    "pedestal": "40c2c4c042644dda87773dfa6d3f70de9029e401139d59ef32575f6db73e3e99.png",
    "threequarter": "9c62de0809f1565b9341bba0a548b4efa2f3c1f04beba616b706bb9940e9f6a8.png",
}


def is_light_bg(r: int, g: int, b: int, bg: tuple[int, int, int], tol: int) -> bool:
    if abs(r - bg[0]) <= tol and abs(g - bg[1]) <= tol and abs(b - bg[2]) <= tol:
        return True
    mx, mn = max(r, g, b), min(r, g, b)
    # Soft studio sweep and contact shadow: light, almost gray.
    if mn >= 198 and (mx - mn) <= 28:
        return True
    if mn >= 176 and (mx - mn) <= 18 and (r + g + b) >= 560:
        return True
    return False


def flood_clear(im: Image.Image, tol: int = 26) -> Image.Image:
    """Make edge-connected light background transparent."""
    im = im.convert("RGBA")
    w, h = im.size
    px = im.load()
    corners = [(0, 0), (w - 1, 0), (0, h - 1), (w - 1, h - 1), (w // 2, 0), (0, h // 2), (w - 1, h // 2)]
    samples = []
    for x, y in corners:
        r, g, b, _ = px[x, y]
        if r > 190 and g > 185 and b > 185:
            samples.append((r, g, b))
    bg = (
        sum(c[0] for c in samples) // len(samples),
        sum(c[1] for c in samples) // len(samples),
        sum(c[2] for c in samples) // len(samples),
    ) if samples else (255, 255, 255)

    seen = bytearray(w * h)
    q: deque[tuple[int, int]] = deque()

    def push(x: int, y: int) -> None:
        i = y * w + x
        if seen[i]:
            return
        r, g, b, a = px[x, y]
        if a < 10 or is_light_bg(r, g, b, bg, tol):
            seen[i] = 1
            q.append((x, y))

    for x in range(w):
        push(x, 0)
        push(x, h - 1)
    for y in range(h):
        push(0, y)
        push(w - 1, y)

    while q:
        x, y = q.popleft()
        r, g, b, a = px[x, y]
        # Feather the edge instead of a hard bite.
        if a > 0 and is_light_bg(r, g, b, bg, tol):
            px[x, y] = (r, g, b, 0)
        for nx, ny in ((x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1)):
            if 0 <= nx < w and 0 <= ny < h:
                push(nx, ny)
    return im


def crop_opaque(im: Image.Image, pad: int = 8) -> Image.Image:
    bbox = im.getbbox()
    if not bbox:
        return im
    x0, y0, x1, y1 = bbox
    x0 = max(0, x0 - pad)
    y0 = max(0, y0 - pad)
    x1 = min(im.width, x1 + pad)
    y1 = min(im.height, y1 + pad)
    return im.crop((x0, y0, x1, y1))


def trim_soft_base(im: Image.Image) -> Image.Image:
    """Cut the faint pedestal. Feet are opaque; the disc is only a soft alpha."""
    im = im.convert("RGBA")
    w, h = im.size
    px = im.load()
    last = 0
    for y in range(h):
        for x in range(w):
            if px[x, y][3] > 200:
                last = y
                break
    y1 = min(h, last + 10)
    return im.crop((0, 0, w, y1))


def keep_largest(im: Image.Image) -> Image.Image:
    """Drop disconnected scraps such as the pedestal slab."""
    im = im.convert("RGBA")
    w, h = im.size
    px = im.load()
    mask = [[px[x, y][3] > 40 for x in range(w)] for y in range(h)]
    comps = components(mask)
    if not comps:
        return im
    comps.sort(key=len, reverse=True)
    keep = set(comps[0])
    for y in range(h):
        for x in range(w):
            if px[x, y][3] > 0 and (x, y) not in keep:
                r, g, b, _ = px[x, y]
                px[x, y] = (r, g, b, 0)
    return im


def components(mask: list[list[bool]]) -> list[list[tuple[int, int]]]:
    h = len(mask)
    w = len(mask[0]) if h else 0
    seen = bytearray(w * h)
    out = []
    for y in range(h):
        row = mask[y]
        for x in range(w):
            i = y * w + x
            if not row[x] or seen[i]:
                continue
            q = deque([(x, y)])
            seen[i] = 1
            cells = []
            while q:
                cx, cy = q.popleft()
                cells.append((cx, cy))
                for nx, ny in ((cx - 1, cy), (cx + 1, cy), (cx, cy - 1), (cx, cy + 1)):
                    if nx < 0 or ny < 0 or nx >= w or ny >= h:
                        continue
                    j = ny * w + nx
                    if seen[j] or not mask[ny][nx]:
                        continue
                    seen[j] = 1
                    q.append((nx, ny))
            out.append(cells)
    return out


def is_orange(r: int, g: int, b: int, a: int) -> bool:
    return a > 180 and r > 150 and 30 < g < 190 and b < 120 and r > g + 25 and r > b + 35


def is_dark(r: int, g: int, b: int, a: int) -> bool:
    return a > 180 and r < 120 and g < 115 and b < 115 and max(r, g, b) - min(r, g, b) < 46


def is_cream(r: int, g: int, b: int, a: int) -> bool:
    if a < 180 or is_orange(r, g, b, a):
        return False
    mx, mn = max(r, g, b), min(r, g, b)
    return r > 186 and g > 168 and b > 145 and (mx - mn) < 58 and r + 8 >= b and g > 140


def split_front(im: Image.Image) -> tuple[Image.Image, Image.Image, dict]:
    """Return (body_with_shield_inpainted, shield_layer, layout).

    Both images keep the same canvas so the shield stacks exactly
    where it sits on the toy at rest.
    """
    im = im.convert("RGBA")
    w, h = im.size
    px = im.load()

    orange = [[False] * w for _ in range(h)]
    dark = [[False] * w for _ in range(h)]
    cream = [[False] * w for _ in range(h)]
    for y in range(h):
        for x in range(w):
            r, g, b, a = px[x, y]
            if is_orange(r, g, b, a):
                orange[y][x] = True
            elif is_dark(r, g, b, a):
                dark[y][x] = True
            elif is_cream(r, g, b, a):
                cream[y][x] = True

    ocomps = [c for c in components(orange) if len(c) > 40]
    ocomps.sort(key=len, reverse=True)
    body_orange = set(ocomps[0]) if ocomps else set()
    extra_orange = []
    for c in ocomps[1:]:
        extra_orange.append(c)

    cream_comps = [c for c in components(cream) if len(c) > 80]
    cream_comps.sort(key=len, reverse=True)
    if not cream_comps:
        raise SystemExit("shield border not found")
    shield_cream = set(cream_comps[0])
    # Close small gaps in the cream ring so the interior flood cannot escape.
    barrier = [[False] * w for _ in range(h)]
    for x, y in shield_cream:
        for dy in range(-2, 3):
            for dx in range(-2, 3):
                nx, ny = x + dx, y + dy
                if 0 <= nx < w and 0 <= ny < h:
                    barrier[ny][nx] = True
    cxs = [p[0] for p in shield_cream]
    cys = [p[1] for p in shield_cream]
    cx0, cx1 = min(cxs), max(cxs)
    cy0, cy1 = min(cys), max(cys)
    sx = (cx0 + cx1) // 2
    sy = (cy0 + cy1) // 2
    # Step inward until we are not on the border.
    for _ in range(40):
        if not barrier[sy][sx] and px[sx, sy][3] > 180:
            break
        sy += 1
        if sy >= h - 2:
            break
    interior: set[tuple[int, int]] = set()
    iq: deque[tuple[int, int]] = deque()
    if not barrier[sy][sx]:
        iq.append((sx, sy))
    seen_i = set()
    while iq:
        x, y = iq.popleft()
        if (x, y) in seen_i or barrier[y][x]:
            continue
        if px[x, y][3] < 40:
            continue
        # Stay inside the ring's bounding box, with a little slack.
        if x < cx0 - 6 or x > cx1 + 6 or y < cy0 - 6 or y > cy1 + 6:
            continue
        seen_i.add((x, y))
        interior.add((x, y))
        for nx, ny in ((x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1)):
            if 0 <= nx < w and 0 <= ny < h:
                iq.append((nx, ny))
    # The check mark is orange and lives in the interior. Anything that
    # flooded into the clay body would be huge; refuse that and fall back.
    if len(interior) > 0.45 * w * h:
        interior = set()
    shield_cells = shield_cream | interior
    # Pull a few pixels of clay into the shield layer so the cut line
    # stays hidden under the shield at rest, and the body underneath is clean.
    fringe: set[tuple[int, int]] = set()
    for x, y in list(shield_cells):
        for dy in range(-3, 4):
            for dx in range(-3, 4):
                if dx * dx + dy * dy > 10:
                    continue
                nx, ny = x + dx, y + dy
                if 0 <= nx < w and 0 <= ny < h and (nx, ny) not in shield_cells:
                    r, g, b, a = px[nx, ny]
                    if a > 200 and is_orange(r, g, b, a):
                        fringe.add((nx, ny))
    shield_cells |= fringe
    check = {p for p in interior if orange[p[1]][p[0]]}
    shield_dark = {p for p in interior if dark[p[1]][p[0]]}
    helmet_dark = set()

    shield = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    sp = shield.load()
    body = im.copy()
    bp = body.load()
    for x, y in shield_cells:
        sp[x, y] = px[x, y]

    # Fill the shield hole with the clay orange just outside the border,
    # then blend only the outer rim so the seam follows the body's shading.
    samples = []
    for x, y in shield_cream:
        for nx, ny in ((x - 4, y), (x + 4, y), (x, y - 4), (x, y + 4), (x - 7, y), (x + 7, y)):
            if 0 <= nx < w and 0 <= ny < h and (nx, ny) not in shield_cells:
                r, g, b, a = bp[nx, ny]
                if a > 220 and is_orange(r, g, b, a):
                    samples.append((r, g, b))
    if not samples:
        samples = [(254, 98, 8)]
    samples.sort()
    mid = samples[len(samples) // 2]
    for x, y in shield_cells:
        bp[x, y] = (mid[0], mid[1], mid[2], 255)
    # Rim blend: pixels of the cream border take a step toward their outside neighbor.
    for x, y in shield_cream:
        cols = []
        for nx, ny in ((x - 3, y), (x + 3, y), (x, y - 3), (x, y + 3)):
            if 0 <= nx < w and 0 <= ny < h and (nx, ny) not in shield_cells:
                r, g, b, a = px[nx, ny]
                if a > 220 and is_orange(r, g, b, a):
                    cols.append((r, g, b))
        if not cols:
            continue
        r = sum(c[0] for c in cols) // len(cols)
        g = sum(c[1] for c in cols) // len(cols)
        b = sum(c[2] for c in cols) // len(cols)
        bp[x, y] = ((mid[0] + r) // 2, (mid[1] + g) // 2, (mid[2] + b) // 2, 255)

    def center(cells: set[tuple[int, int]]) -> tuple[float, float] | None:
        if not cells:
            return None
        return (sum(p[0] for p in cells) / len(cells) / w, sum(p[1] for p in cells) / len(cells) / h)

    # Eyes sit in a tight band on the face. The helmet flaps are darker and
    # lower, so the band keeps them out. The smile is the component below.
    face_dark = [[False] * w for _ in range(h)]
    y_eye0, y_eye1 = int(h * 0.31), int(h * 0.365)
    for y in range(y_eye0, y_eye1):
        for x in range(int(w * 0.28), int(w * 0.72)):
            if dark[y][x]:
                face_dark[y][x] = True
    eyes = []
    for c in components(face_dark):
        if len(c) < 40:
            continue
        cx = sum(p[0] for p in c) / len(c) / w
        cy = sum(p[1] for p in c) / len(c) / h
        eyes.append((len(c), cx, cy))
    eyes = sorted(eyes, key=lambda p: p[1])[:2]
    mouth_parts = []
    y_m0, y_m1 = int(h * 0.36), int(h * 0.44)
    mouth_mask = [[False] * w for _ in range(h)]
    for y in range(y_m0, y_m1):
        for x in range(int(w * 0.38), int(w * 0.62)):
            if dark[y][x]:
                mouth_mask[y][x] = True
    for c in components(mouth_mask):
        if len(c) < 30:
            continue
        cx = sum(p[0] for p in c) / len(c) / w
        cy = sum(p[1] for p in c) / len(c) / h
        mouth_parts.append((len(c), cx, cy))
    layout = {
        "width": w,
        "height": h,
        "shield": {
            "cx": center(shield_cells)[0] if shield_cells else 0.5,
            "cy": center(shield_cells)[1] if shield_cells else 0.55,
        },
        "check": {
            "cx": center(check)[0] if check else 0.5,
            "cy": center(check)[1] if check else 0.55,
        },
        "eyes": [{"cx": p[1], "cy": p[2], "n": p[0]} for p in eyes],
        "mouth": (
            {"cx": mouth_parts[0][1], "cy": mouth_parts[0][2]} if mouth_parts else {"cx": 0.47, "cy": 0.39}
        ),
        "orange": "#F65B0C",
        "charcoal": "#2F2C2A",
    }
    return body, shield, layout


def save_png(im: Image.Image, path: Path, max_h: int | None = None) -> None:
    if max_h and im.height > max_h:
        ratio = max_h / im.height
        im = im.resize((max(1, int(im.width * ratio)), max_h), Image.Resampling.LANCZOS)
    path.parent.mkdir(parents=True, exist_ok=True)
    im.save(path, "PNG", optimize=True)


def slice_turnaround(im: Image.Image) -> dict[str, Image.Image]:
    # Columns measured on the official 1600×800 turnaround (characters only).
    bands = {
        "front": (40, 250, 360, 660),
        "left": (470, 250, 770, 660),
        "back": (830, 250, 1190, 660),
        "right": (1210, 250, 1520, 660),
    }
    out = {}
    for name, box in bands.items():
        cut = flood_clear(im.crop(box), tol=22)
        out[name] = crop_opaque(cut, pad=6)
    # Wordmark sits centered on the top row.
    logo = flood_clear(im.crop((450, 20, 1160, 200)), tol=22)
    out["wordmark"] = crop_opaque(logo, pad=4)
    return out


def main() -> None:
    src = Path(sys.argv[1] if len(sys.argv) > 1 else "/home/ubuntu/.cursor/projects/workspace/assets")
    OUT.mkdir(parents=True, exist_ok=True)

    pedestal = flood_clear(Image.open(src / NAMES["pedestal"]))
    pedestal = keep_largest(pedestal)
    pedestal = trim_soft_base(pedestal)
    # The white disc between the feet is enclosed, so the edge flood never
    # reaches it. It is the only near-white region on the toy.
    pp = pedestal.load()
    pw, ph = pedestal.size
    for y in range(int(ph * 0.78), ph):
        for x in range(pw):
            r, g, b, a = pp[x, y]
            if a > 0 and min(r, g, b) > 185 and max(r, g, b) - min(r, g, b) < 32:
                pp[x, y] = (r, g, b, 0)
    pedestal = crop_opaque(pedestal, pad=12)
    body, shield, layout = split_front(pedestal)
    save_png(body, OUT / "body.png", max_h=1100)
    # Shield must share the body's final pixel size.
    if shield.size != body.size:
        shield = shield.resize(body.size, Image.Resampling.LANCZOS)
    # If body was downscaled inside save_png, rebuild both at the same scale.
    if body.height > 1100:
        ratio = 1100 / body.height
        nw, nh = max(1, int(body.width * ratio)), 1100
        body = body.resize((nw, nh), Image.Resampling.LANCZOS)
        shield = shield.resize((nw, nh), Image.Resampling.LANCZOS)
        layout["width"], layout["height"] = nw, nh
    body.save(OUT / "body.png", "PNG", optimize=True)
    shield.save(OUT / "shield.png", "PNG", optimize=True)

    # Composite check (rest pose) for the static fallback and previews.
    rest = body.copy()
    rest.alpha_composite(shield)
    rest.save(OUT / "rest.png", "PNG", optimize=True)

    turn = slice_turnaround(Image.open(src / NAMES["turnaround"]).convert("RGBA"))
    for name, im in turn.items():
        save_png(im, OUT / f"turn-{name}.png", max_h=720)

    for key, fname in (
        ("stand", "pose-stand.png"),
        ("threequarter", "pose-side.png"),
        ("deflect", "pose-deflect.png"),
        ("face", "pose-face.png"),
    ):
        cut = crop_opaque(flood_clear(Image.open(src / NAMES[key])), pad=4)
        save_png(cut, OUT / fname, max_h=1000)

    # Laptop scene: keep it, but the office background is not a flat sweep.
    # We still drop the light wall so the mascot can sit on a soft card.
    laptop = crop_opaque(flood_clear(Image.open(src / NAMES["laptop"]), tol=18), pad=2)
    save_png(laptop, OUT / "pose-laptop.png", max_h=900)

    layout["files"] = {
        "body": "body.png",
        "shield": "shield.png",
        "rest": "rest.png",
    }
    (OUT / "layout.json").write_text(json.dumps(layout, indent=2), encoding="utf-8")
    print("wrote", OUT)
    print(json.dumps(layout, indent=2))


if __name__ == "__main__":
    main()
