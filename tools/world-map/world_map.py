#!/usr/bin/env python3
"""Builds crates/sigillr-web/data/world.txt, the shapes of the directory's country map (FTR-035).

Source: Natural Earth, "Admin 0 - Countries", 1:110m scale, version 5.1.1.
        https://www.naturalearthdata.com/downloads/110m-cultural-vectors/110m-admin-0-countries/
        https://naciscdn.org/naturalearth/110m/cultural/ne_110m_admin_0_countries.zip
Licence: public domain. Natural Earth's terms of use: "All versions of Natural Earth raster + vector
        map data found on this website are in the public domain. You may use the maps in any manner,
        including modifying the content and design, electronic dissemination, and offset
        printing. The primary authors are Tom Patterson and Nathaniel Vaughn Kelso, and
        are supported by the North American Cartographic Information Society (NACIS)."
        (https://www.naturalearthdata.com/about/terms-of-use/)

Usage (not part of the build; the generated file is committed):

    python3 tools/world-map/world_map.py ne_110m_admin_0_countries.shp \
        crates/sigillr-account/data/geography.txt > crates/sigillr-web/data/world.txt

What it does: reads the shapefile and its .dbf (standard library only), projects each polygon
equirectangularly into a 1000 by 500 box (x = (lon + 180) / 360 * 1000, y = (90 - lat) / 180 * 500),
simplifies every ring with Douglas-Peucker at TOLERANCE units, drops rings under MIN_AREA square
units (the largest ring of a country is always kept), and writes one line per country,
`<ISO 3166-1 alpha-2> <SVG path data>`, in relative `l` commands with one decimal. A country whose
code is not in the geography list (Kosovo, Antarctica, disputed areas without a code) is left
out; the code is `ISO_A2`, or `ISO_A2_EH` where Natural Earth gives -99 (France, Norway, ...).
Countries too small for 1:110m (island states) have no shape in the source and appear in the
table only.
"""
import struct
import sys

TOLERANCE = 0.35
MIN_AREA = 0.6
SKIP = {"AQ"}


def dbf_rows(path):
    d = open(path, "rb").read()
    n, hl, rl = struct.unpack("<xxxxIHH", d[:12])
    fields, o = [], 32
    while d[o] != 0x0D:
        fields.append((d[o:o + 11].split(b"\0")[0].decode(), d[o + 16]))
        o += 32
    rows = []
    for i in range(n):
        rec = d[hl + i * rl: hl + (i + 1) * rl]
        pos, row = 1, {}
        for name, ln in fields:
            row[name] = rec[pos:pos + ln].decode("utf-8", "replace").strip("\0 ")
            pos += ln
        rows.append(row)
    return rows


def shp_polygons(path):
    d = open(path, "rb").read()
    o, out = 100, []
    while o < len(d):
        _, clen = struct.unpack(">ii", d[o:o + 8])
        body = d[o + 8: o + 8 + clen * 2]
        o += 8 + clen * 2
        stype = struct.unpack("<i", body[:4])[0]
        if stype == 0:
            out.append([])
            continue
        nparts, npts = struct.unpack("<ii", body[36:44])
        parts = list(struct.unpack("<%di" % nparts, body[44:44 + 4 * nparts]))
        p0 = 44 + 4 * nparts
        pts = [struct.unpack("<dd", body[p0 + 16 * i: p0 + 16 * i + 16]) for i in range(npts)]
        parts.append(npts)
        out.append([pts[parts[i]:parts[i + 1]] for i in range(nparts)])
    return out


def project(lon, lat):
    return ((lon + 180.0) / 360.0 * 1000.0, (90.0 - lat) / 180.0 * 500.0)


def area(ring):
    s = 0.0
    for (x1, y1), (x2, y2) in zip(ring, ring[1:] + ring[:1]):
        s += x1 * y2 - x2 * y1
    return abs(s) / 2.0


def dp(points, tol):
    if len(points) < 3:
        return points
    (x1, y1), (x2, y2) = points[0], points[-1]
    dx, dy = x2 - x1, y2 - y1
    norm = (dx * dx + dy * dy) ** 0.5
    best, idx = -1.0, 0
    for i in range(1, len(points) - 1):
        x, y = points[i]
        dist = (abs(dy * x - dx * y + x2 * y1 - y2 * x1) / norm) if norm else ((x - x1) ** 2 + (y - y1) ** 2) ** 0.5
        if dist > best:
            best, idx = dist, i
    if best <= tol:
        return [points[0], points[-1]]
    return dp(points[:idx + 1], tol)[:-1] + dp(points[idx:], tol)


def num(v):
    t = ("%.1f" % v).rstrip("0").rstrip(".")
    return "0" if t in ("-0", "") else t


def path(rings):
    out = []
    for ring in rings:
        pts = [project(*p) for p in ring]
        if pts[0] == pts[-1]:
            pts = pts[:-1]
        pts = dp(pts + [pts[0]], TOLERANCE)[:-1]
        if len(pts) < 3:
            continue
        x, y = round(pts[0][0], 1), round(pts[0][1], 1)
        seg = ["M%s %s" % (num(x), num(y))]
        px, py = x, y
        rel = []
        for qx, qy in pts[1:]:
            qx, qy = round(qx, 1), round(qy, 1)
            rel.append("%s %s" % (num(qx - px), num(qy - py)))
            px, py = qx, qy
        seg.append("l" + " ".join(rel) + "z")
        out.append("".join(seg))
    return "".join(out)


def main(shp, geography):
    known = {l.split(" ", 1)[0] for l in open(geography, encoding="utf-8")
             if l.strip() and not l.startswith("#")}
    shapes = shp_polygons(shp)
    rows = dbf_rows(shp[:-4] + ".dbf")
    lines = {}
    for row, polys in zip(rows, shapes):
        code = row["ISO_A2"] if row["ISO_A2"] not in ("-99", "") else row["ISO_A2_EH"]
        if code not in known or code in SKIP:
            continue
        rings = [[(p[0], p[1]) for p in r] for r in polys]
        big = max(rings, key=lambda r: area([project(*p) for p in r]))
        keep = [r for r in rings if r is big or area([project(*p) for p in r]) >= MIN_AREA]
        d = path(keep)
        if d:
            lines[code] = d
    sys.stdout.write("# The shapes of the directory's country map (FTR-035), generated by tools/world-map/world_map.py.\n")
    sys.stdout.write("# Source: Natural Earth, Admin 0 - Countries, 1:110m, version 5.1.1 (public domain).\n")
    sys.stdout.write("# One line per country: ISO 3166-1 alpha-2 code, then SVG path data in a 1000 by 500 box (equirectangular).\n")
    for code in sorted(lines):
        sys.stdout.write("%s %s\n" % (code, lines[code]))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
