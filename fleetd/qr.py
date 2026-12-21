"""Pure-Python QR Code generator (Byte mode, ISO/IEC 18004) & PNG icon generator."""
from __future__ import annotations

import struct
import zlib

# GF(256) with primitive polynomial 0x11D
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    return 0 if (a == 0 or b == 0) else _EXP[_LOG[a] + _LOG[b]]


def _rs_gen(degree: int) -> list[int]:
    g = [1]
    for i in range(degree):
        ng = [0] * (len(g) + 1)
        a = _EXP[i]
        for j, coef in enumerate(g):
            ng[j] ^= coef
            ng[j + 1] ^= _gf_mul(coef, a)
        g = ng
    return g


def _rs_ecc(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_gen(ec_len)
    res = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = res[i]
        if coef != 0:
            for j, g in enumerate(gen):
                res[i + j] ^= _gf_mul(g, coef)
    return res[len(data) :]


# Versions 1..7 at EC Level M (single block up to v2, multi-block for v3..7)
# tuple: (version, total_data_cw, ec_per_block, [(count, data_cw), ...], align_coords)
_SPEC_M = [
    (1, 16, 10, [(1, 16)], []),
    (2, 28, 16, [(1, 28)], [6, 18]),
    (3, 44, 26, [(1, 44)], [6, 22]),
    (4, 64, 18, [(2, 32)], [6, 26]),
    (5, 86, 24, [(2, 43)], [6, 30]),
    (6, 108, 16, [(4, 27)], [6, 34]),
    (7, 124, 18, [(4, 31)], [6, 22, 38]),
]


def encode_qr(text: str) -> list[list[bool]]:
    """Encode UTF-8 text into a boolean QR matrix (True = dark module)."""
    raw = text.encode("utf-8")
    spec = None
    for s in _SPEC_M:
        # 4-bit mode (0100) + 8-bit count + raw bytes + 4-bit terminator fits in data_cw * 8
        if (4 + 8 + len(raw) * 8) <= s[1] * 8:
            spec = s
            break
    if spec is None:
        raise ValueError(f"Text too long for QR v1-v7 ({len(raw)} bytes)")

    ver, data_cw, ec_len, blocks_spec, align = spec
    bits: list[int] = []

    def push_bits(val: int, length: int) -> None:
        for shift in range(length - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push_bits(0b0100, 4)  # Byte mode
    push_bits(len(raw), 8)  # Character count (8 bits for v1..v9)
    for b in raw:
        push_bits(b, 8)
    rem_bits = data_cw * 8 - len(bits)
    push_bits(0, min(4, rem_bits))
    while len(bits) % 8 != 0:
        bits.append(0)
    codewords = [
        int("".join(str(x) for x in bits[i : i + 8]), 2)
        for i in range(0, len(bits), 8)
    ]
    pad_bytes = [0xEC, 0x11]
    p_idx = 0
    while len(codewords) < data_cw:
        codewords.append(pad_bytes[p_idx % 2])
        p_idx += 1

    # Split into blocks and compute RS ECC
    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    off = 0
    for count, b_dcw in blocks_spec:
        for _ in range(count):
            blk = codewords[off : off + b_dcw]
            off += b_dcw
            data_blocks.append(blk)
            ec_blocks.append(_rs_ecc(blk, ec_len))

    interleaved: list[int] = []
    max_d = max(len(b) for b in data_blocks)
    for i in range(max_d):
        for blk in data_blocks:
            if i < len(blk):
                interleaved.append(blk[i])
    for i in range(ec_len):
        for ec in ec_blocks:
            interleaved.append(ec[i])

    stream: list[int] = []
    for cw in interleaved:
        for s in range(7, -1, -1):
            stream.append((cw >> s) & 1)
    # Remainder bits for v2..v6 = 7, v7 = 0
    stream.extend([0] * (7 if 2 <= ver <= 6 else 0))

    size = 17 + 4 * ver
    grid: list[list[bool | None]] = [[None] * size for _ in range(size)]
    reserved: list[list[bool]] = [[False] * size for _ in range(size)]

    def set_fn(r: int, c: int, val: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            grid[r][c] = val
            reserved[r][c] = True

    def draw_finder(r0: int, c0: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if dr in (-1, 7) or dc in (-1, 7):
                    set_fn(r, c, False)
                elif dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4):
                    set_fn(r, c, True)
                else:
                    set_fn(r, c, False)

    draw_finder(0, 0)
    draw_finder(0, size - 7)
    draw_finder(size - 7, 0)

    # Alignment patterns
    for r in align:
        for c in align:
            if reserved[r][c]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    set_fn(r + dr, c + dc, max(abs(dr), abs(dc)) != 1)

    # Timing patterns
    for i in range(8, size - 8):
        if not reserved[6][i]:
            set_fn(6, i, i % 2 == 0)
        if not reserved[i][6]:
            set_fn(i, 6, i % 2 == 0)

    # Dark module + reserve format/version areas
    set_fn(size - 8, 8, True)
    for i in range(9):
        if not reserved[8][i]:
            reserved[8][i] = True
            grid[8][i] = False
        if not reserved[i][8]:
            reserved[i][8] = True
            grid[i][8] = False
    for i in range(8):
        reserved[8][size - 1 - i] = True
        grid[8][size - 1 - i] = False
        if i < 7:
            reserved[size - 1 - i][8] = True
            grid[size - 1 - i][8] = False

    if ver >= 7:
        # Reserve 6x3 version info blocks and write BCH(18, 6) version info
        vbits = ver << 12
        g_ver = 0x1F25
        for shift in range(17, 11, -1):
            if vbits & (1 << shift):
                vbits ^= g_ver << (shift - 12)
        v_code = (ver << 12) | vbits
        for i in range(18):
            bit = bool((v_code >> i) & 1)
            r = i // 3
            c = size - 11 + (i % 3)
            set_fn(r, c, bit)
            set_fn(c, r, bit)

    # Place data bits in zig-zag upward/downward column pairs
    bit_idx = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not reserved[r][c]:
                    b = bool(stream[bit_idx]) if bit_idx < len(stream) else False
                    grid[r][c] = b
                    bit_idx += 1
        col -= 2
        upward = not upward

    def mask_fn(m: int, r: int, c: int) -> bool:
        if m == 0:
            return (r + c) % 2 == 0
        if m == 1:
            return r % 2 == 0
        if m == 2:
            return c % 3 == 0
        if m == 3:
            return (r + c) % 3 == 0
        if m == 4:
            return ((r // 2) + (c // 3)) % 2 == 0
        if m == 5:
            return ((r * c) % 2) + ((r * c) % 3) == 0
        if m == 6:
            return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
        return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0

    def apply_format(mat: list[list[bool]], mask_id: int) -> None:
        # EC level M = 00 -> 5-bit data = (00 << 3) | mask_id
        fmt_data = mask_id
        rem = fmt_data << 10
        g_fmt = 0x537
        for shift in range(14, 9, -1):
            if rem & (1 << shift):
                rem ^= g_fmt << (shift - 10)
        fmt = ((fmt_data << 10) | rem) ^ 0x5412
        # ISO/IEC 18004: bit 14 (MSB) starts at (8,0) & (size-1,8); bit 0 (LSB) ends at (0,8) & (8,size-1).
        tl_coords = [
            (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
            (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
        ]
        tr_bl_coords = [
            (size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8),
            (size - 5, 8), (size - 6, 8), (size - 7, 8),
            (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5),
            (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1),
        ]
        for idx in range(15):
            bit = bool((fmt >> (14 - idx)) & 1)
            r1, c1 = tl_coords[idx]
            r2, c2 = tr_bl_coords[idx]
            mat[r1][c1] = bit
            mat[r2][c2] = bit

    def penalty(mat: list[list[bool]]) -> int:
        score = 0
        for row in mat:
            run = 1
            for c in range(1, size):
                if row[c] == row[c - 1]:
                    run += 1
                else:
                    if run >= 5:
                        score += 3 + (run - 5)
                    run = 1
            if run >= 5:
                score += 3 + (run - 5)
        for c in range(size):
            run = 1
            for r in range(1, size):
                if mat[r][c] == mat[r - 1][c]:
                    run += 1
                else:
                    if run >= 5:
                        score += 3 + (run - 5)
                    run = 1
            if run >= 5:
                score += 3 + (run - 5)
        for r in range(size - 1):
            for c in range(size - 1):
                v = mat[r][c]
                if mat[r][c + 1] == v and mat[r + 1][c] == v and mat[r + 1][c + 1] == v:
                    score += 3
        dark = sum(1 for r in mat for v in r if v)
        pct = (dark * 100) / (size * size)
        score += int(abs(pct - 50) // 5) * 10
        return score

    best_mat: list[list[bool]] | None = None
    best_score = 10**9
    for m in range(8):
        cand = [
            [
                (bool(grid[r][c]) ^ mask_fn(m, r, c)) if not reserved[r][c] else bool(grid[r][c])
                for c in range(size)
            ]
            for r in range(size)
        ]
        apply_format(cand, m)
        sc = penalty(cand)
        if sc < best_score:
            best_score = sc
            best_mat = cand

    assert best_mat is not None
    return best_mat


def render_svg(text: str, box_size: int = 8, quiet: int = 4) -> str:
    """Render QR code as crisp standalone SVG."""
    mat = encode_qr(text)
    n = len(mat)
    total = (n + 2 * quiet) * box_size
    rects = []
    for r in range(n):
        for c in range(n):
            if mat[r][c]:
                x = (c + quiet) * box_size
                y = (r + quiet) * box_size
                rects.append(f'<rect x="{x}" y="{y}" width="{box_size}" height="{box_size}"/>')
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" '
        f'width="{total}" height="{total}" shape-rendering="crispEdges">'
        f'<rect width="100%" height="100%" fill="#ffffff"/>'
        f'<g fill="#0b0f17">{"".join(rects)}</g></svg>'
    )


def render_terminal(text: str, quiet: int = 2) -> str:
    """Render QR code using Unicode half-blocks for scannable terminal display."""
    mat = encode_qr(text)
    n = len(mat)
    padded: list[list[bool]] = []
    pad_row = [False] * (n + 2 * quiet)
    for _ in range(quiet):
        padded.append(pad_row)
    for row in mat:
        padded.append(([False] * quiet) + row + ([False] * quiet))
    for _ in range(quiet):
        padded.append(pad_row)
    if len(padded) % 2 == 1:
        padded.append(pad_row)

    lines: list[str] = []
    # White background with black foreground (invert matrix colors into ANSI black-on-white)
    for r in range(0, len(padded), 2):
        chars: list[str] = []
        top = padded[r]
        bot = padded[r + 1]
        for c in range(len(top)):
            t, b = top[c], bot[c]
            if t and b:
                chars.append("█")
            elif t and not b:
                chars.append("▀")
            elif not t and b:
                chars.append("▄")
            else:
                chars.append(" ")
        lines.append("\033[30;47m" + "".join(chars) + "\033[0m")
    return "\n".join(lines)


def generate_apple_touch_png(size: int = 180) -> bytes:
    """Generate a crisp 180x180 dark-mode Fleet Deck PNG app icon using pure Python stdlib."""
    rows = bytearray()
    bg = (11, 15, 23, 255)
    card = (21, 29, 43, 255)
    blue = (86, 180, 233, 255)   # Okabe-Ito sky blue
    green = (0, 158, 115, 255)   # Okabe-Ito bluish green
    amber = (230, 159, 0, 255)   # Okabe-Ito orange/amber

    pad = size // 8
    rad = size // 5
    for y in range(size):
        rows.append(0)  # PNG filter type 0
        for x in range(size):
            px = bg
            # Inner rounded panel
            in_x = pad <= x < size - pad
            in_y = pad <= y < size - pad
            if in_x and in_y:
                dx = max(0, (pad + rad // 2) - x, x - (size - pad - rad // 2 - 1))
                dy = max(0, (pad + rad // 2) - y, y - (size - pad - rad // 2 - 1))
                if dx * dx + dy * dy <= (rad // 2 + 1) ** 2 or (
                    x >= pad + rad // 2 and x < size - pad - rad // 2
                ) or (y >= pad + rad // 2 and y < size - pad - rad // 2):
                    px = card

            # Three sleek horizontal session bars inside the icon
            bx0, bx1 = int(size * 0.25), int(size * 0.75)
            h = max(8, size // 12)
            y1, y2, y3 = int(size * 0.31), int(size * 0.47), int(size * 0.63)
            if bx0 <= x < bx1:
                if y1 <= y < y1 + h:
                    px = blue if x < int(size * 0.68) else (44, 56, 78, 255)
                elif y2 <= y < y2 + h:
                    px = green if x < int(size * 0.56) else (44, 56, 78, 255)
                elif y3 <= y < y3 + h:
                    px = amber if x < int(size * 0.48) else (44, 56, 78, 255)
            rows.extend(px)

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(rows), 9)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")
