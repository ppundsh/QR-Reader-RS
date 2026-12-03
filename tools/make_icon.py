# Regenerates assets/app.ico and assets/icon.png.  Usage: python tools/make_icon.py assets   (needs Pillow)
from PIL import Image, ImageDraw, ImageFilter
import sys

def lerp(a, b, t): return tuple(int(a[i] + (b[i]-a[i])*t) for i in range(len(a)))

def draw(S, simple=False):
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    # background: diagonal blue gradient tile
    grad = Image.new("RGBA", (S, S))
    gp = grad.load()
    c1, c2 = (0x0F, 0x5C, 0xD8, 255), (0x3F, 0xC1, 0xFF, 255)
    for y in range(S):
        for x in range(S):
            gp[x, y] = lerp(c1, c2, (x + (S - y)) / (2 * S))
    mask = Image.new("L", (S, S), 0)
    m = 0.06 * S
    ImageDraw.Draw(mask).rounded_rectangle([m, m, S - m, S - m], radius=0.22 * S, fill=255)
    img.paste(grad, (0, 0), mask)
    # subtle top highlight
    hl = Image.new("L", (S, S), 0)
    hp = hl.load()
    for yy in range(int(S * 0.55)):
        v = int(34 * (1 - yy / (S * 0.55)))
        for xx in range(S):
            hp[xx, yy] = v
    hl = Image.composite(hl, Image.new("L", (S, S), 0), mask)
    img.paste((255, 255, 255, 255), (0, 0), hl)

    W = (255, 255, 255, 255)
    pad = 0.2 * S
    u = (S - 2 * pad) / 9.0          # 9x9 grid, finders take 3x3 in three corners
    fs = 3 * u
    inner_c = lerp(c1, c2, 0.35)
    y = S * 0.5
    # scan-line glow first, so everything white stays crisp on top
    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(glow).rounded_rectangle([S * 0.1, y - S * 0.04, S * 0.9, y + S * 0.04], radius=S * 0.04,
                                           fill=(140, 255, 240, 150))
    img.alpha_composite(glow.filter(ImageFilter.GaussianBlur(S * 0.035)))
    d = ImageDraw.Draw(img)
    def cell(cx, cy):
        return pad + cx * u, pad + cy * u
    def finder(cx, cy):
        x, yy = cell(cx, cy)
        g = u * 0.1
        d.rounded_rectangle([x + g, yy + g, x + fs - g, yy + fs - g], radius=fs * 0.26, fill=W)
        t = u * 0.62
        d.rounded_rectangle([x + t, yy + t, x + fs - t, yy + fs - t], radius=fs * 0.16, fill=inner_c)
        t2 = u * 1.05
        d.rounded_rectangle([x + t2, yy + t2, x + fs - t2, yy + fs - t2], radius=fs * 0.08, fill=W)
    finder(0, 0); finder(6, 0); finder(0, 6)
    if not simple:
        cells = [(4, 0), (4, 2), (5, 1), (0, 4), (2, 4), (4, 4), (7, 4), (5, 5), (8, 5),
                 (4, 6), (6, 6), (8, 7), (5, 7), (7, 8), (4, 8)]
        for cx, cy in cells:
            x, yy = cell(cx, cy)
            g = u * 0.14
            d.rounded_rectangle([x + g, yy + g, x + u - g, yy + u - g], radius=u * 0.22, fill=W)
    lw = max(1.0, S * 0.024)
    d.rounded_rectangle([S * 0.12, y - lw / 2, S * 0.88, y + lw / 2], radius=lw / 2, fill=(225, 255, 252, 255))
    return Image.composite(img, Image.new("RGBA", (S, S), (0, 0, 0, 0)), mask)

out = sys.argv[1]
big = draw(1024)
big.save(out + "/icon.png")
sizes = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]
frames = []
for s in sizes:
    src = draw(512, simple=(s <= 32))
    frames.append(src.resize((s, s), Image.LANCZOS))
frames[-1].save(out + "/app.ico", format="ICO", sizes=[(s, s) for s in sizes], append_images=frames[:-1])
