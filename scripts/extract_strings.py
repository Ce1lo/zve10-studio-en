#!/usr/bin/env python3
"""Extract translatable Chinese strings from an unsigned ZVStudio IPA.

Covers four sources inside Payload/ZVStudio.app:
  1. Info.plist (iOS permission usage descriptions & string values)
  2. manifest.json (built-in LUT group names — translated at display time only)
  3. Mach-O __TEXT,__cstring (long UTF-8 string literals >= 16 bytes)
  4. Mach-O __TEXT,__const / __DATA_CONST,__const / __DATA,__data & ARM64 __TEXT,__text
     (Swift small strings <= 15 bytes with tag 0xA1..0xAF, e.g. 1-5 char buttons/tabs)
  5. Reconstructed SwiftUI LocalizedStringKey.StringInterpolation format keys
     (e.g. "已选 %lld 张", "查看连接日志（%lld 行）")
"""

from __future__ import annotations

import argparse
import json
import plistlib
import re
import struct
import sys
import zipfile
from pathlib import Path

CJK_RE = re.compile(r"[\u4e00-\u9fff]")

# Obvious internal diagnostic / console log lines that never need UI translation.
LOG_PREFIXES = (
    "\n===== ",
    " [INFO] ",
    " [WARN] ",
    " [ERROR] ",
    " [DEBUG] ",
    "[诊断]",
    "=== ",
)


def is_clean_cjk_string(s: str) -> bool:
    if not s or not CJK_RE.search(s):
        return False
    if "\x00" in s or "\ufffd" in s:
        return False
    for ch in s:
        o = ord(ch)
        if o < 0x20 and ch not in ("\n", "\r", "\t"):
            return False
        if o == 0x7F:
            return False
    return True


def is_debug_log(s: str) -> bool:
    if any(s.startswith(p) for p in LOG_PREFIXES):
        return True
    if "=====" in s and "日志" in s:
        return True
    # Diagnostic key=value fragments like " 型号=", " 密码长度=", " 兜底="
    if s.startswith(" ") and s.endswith("=") and len(s) <= 12:
        return True
    return False


def decode_bitmask_imm(n_bit: int, immr: int, imms: int) -> int | None:
    """ARM64 DecodeBitMasks for 64-bit logical immediates (ORR Xd, Xn, #imm)."""
    val = (n_bit << 6) | (~imms & 0x3F)
    length = val.bit_length() - 1
    if length < 1:
        return None
    levels = (1 << length) - 1
    s_val = imms & levels
    r_val = immr & levels
    esize = 1 << length
    welem = (1 << (s_val + 1)) - 1
    if r_val:
        welem = ((welem >> r_val) | (welem << (esize - r_val))) & ((1 << esize) - 1)
    out = 0
    for shift in range(0, 64, esize):
        out |= welem << shift
    return out & 0xFFFFFFFFFFFFFFFF


def parse_macho(data: bytes):
    magic, _, _, _, ncmds, _, _, _ = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != 0xFEEDFACF:
        raise ValueError(f"Unsupported Mach-O magic: {hex(magic)} (expected 64-bit LE)")
    off = 32
    sections: dict[tuple[str, str], tuple[int, int, int, int, int]] = {}
    symtab = None
    dysymtab = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            soff = off + 72
            for _ in range(nsects):
                sectname = data[soff : soff + 16].split(b"\0")[0].decode("ascii", "ignore")
                sseg = data[soff + 16 : soff + 32].split(b"\0")[0].decode("ascii", "ignore")
                addr, size, foff, _align, _reloff, _nreloc, _fl, r1, r2, _r3 = struct.unpack_from(
                    "<QQIIIIIIII", data, soff + 32
                )
                sections[(sseg, sectname)] = (addr, size, foff, r1, r2)
                soff += 80
        elif cmd == 0x02:  # LC_SYMTAB
            symtab = struct.unpack_from("<IIII", data, off + 8)
        elif cmd == 0x0B:  # LC_DYSYMTAB
            dysymtab = struct.unpack_from("<IIIIIIIIIIIIIIIIII", data, off + 8)
        off += cmdsize
    return sections, symtab, dysymtab


def extract_from_macho(data: bytes) -> dict[str, list[str]]:
    sections, symtab, dysymtab = parse_macho(data)

    # 1. __TEXT,__cstring
    cstrings: set[str] = set()
    cstr_addr, cstr_size, cstr_foff, _, _ = sections[("__TEXT", "__cstring")]
    for raw in data[cstr_foff : cstr_foff + cstr_size].split(b"\0"):
        if not raw:
            continue
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if is_clean_cjk_string(s):
            cstrings.add(s)

    # 2. Swift small strings (tag 0xA1..0xAF) in const/data sections
    small_strings: set[str] = set()
    for sec_key in (("__TEXT", "__const"), ("__DATA_CONST", "__const"), ("__DATA", "__data")):
        if sec_key not in sections:
            continue
        _, sz, fo, _, _ = sections[sec_key]
        chunk = data[fo : fo + sz]
        for i in range(0, len(chunk) - 16, 8):
            b = chunk[i : i + 16]
            tag = b[15]
            if 0xA1 <= tag <= 0xAF:
                n = tag & 0x0F
                if all(x == 0 for x in b[n:15]):
                    try:
                        s = b[:n].decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                    if is_clean_cjk_string(s):
                        small_strings.add(s)

    # Build stub map for ARM64 instruction scan
    stub_map: dict[int, str] = {}
    if symtab and dysymtab and ("__TEXT", "__stubs") in sections:
        symoff, nsyms, stroff, _ = symtab
        indirectsymoff = dysymtab[12]
        stub_addr, stub_size, _, stub_r1, stub_r2 = sections[("__TEXT", "__stubs")]
        entry_sz = stub_r2 if stub_r2 else 12
        for i in range(stub_size // entry_sz):
            sym_idx = struct.unpack_from("<I", data, indirectsymoff + (stub_r1 + i) * 4)[0]
            if sym_idx < nsyms:
                n_strx = struct.unpack_from("<I", data, symoff + sym_idx * 16)[0]
                end = data.find(b"\0", stroff + n_strx)
                stub_map[stub_addr + i * entry_sz] = data[stroff + n_strx : end].decode("ascii", "ignore")

    # 3 & 4. ARM64 __TEXT,__text scan for inline Swift small strings + interpolated LocalizedStringKey
    text_addr, text_size, text_foff, _, _ = sections[("__TEXT", "__text")]
    insns = struct.unpack_from(f"<{text_size // 4}I", data, text_foff)

    def decode_swift_str(lo: int | None, hi: int | None) -> str | None:
        if lo is None or hi is None:
            return None
        tag = (hi >> 56) & 0xFF
        if tag == 0xE0 and lo == 0 and (hi & 0x00FFFFFFFFFFFFFF) == 0:
            return ""
        if (0xA1 <= tag <= 0xAF) or (0xE1 <= tag <= 0xEF):
            n = tag & 0x0F
            raw = struct.pack("<QQ", lo, hi)
            if all(x == 0 for x in raw[n:15]):
                try:
                    s = raw[:n].decode("utf-8")
                    if "\x00" not in s and "\ufffd" not in s:
                        return s
                except UnicodeDecodeError:
                    return None
        if hi & 0x8000000000000000:
            ptr = (hi & 0x00FFFFFFFFFFFFFF) + 0x20
            length = lo & 0xFFFFFFFFFFFF
            if cstr_addr <= ptr < cstr_addr + cstr_size and 0 <= length < 4096:
                o = cstr_foff + (ptr - cstr_addr)
                try:
                    return data[o : o + length].decode("utf-8")
                except UnicodeDecodeError:
                    pass
        return None

    def maybe_record_small(lo: int | None, hi: int | None):
        if lo is None or hi is None:
            return
        tag = (hi >> 56) & 0xFF
        if 0xA1 <= tag <= 0xAF:
            n = tag & 0x0F
            raw = struct.pack("<QQ", lo, hi)
            if all(x == 0 for x in raw[n:15]):
                try:
                    s = raw[:n].decode("utf-8")
                except UnicodeDecodeError:
                    return
                if is_clean_cjk_string(s):
                    small_strings.add(s)

    regs: list[int | None] = [None] * 32
    in_interp = False
    parts: list[str] = []
    interpolated: set[str] = set()
    recent_csels: list[tuple[int, int, int]] = []  # (insn_idx, rn, rm)

    for i, insn in enumerate(insns):
        pc = text_addr + i * 4
        top9 = insn & 0xFF800000
        updated_rd = -1
        is_csel = (insn & 0x7FE00C00) == 0x1A800000

        if top9 == 0xD2800000 or top9 == 0x52800000:  # MOVZ Xd/Wd
            rd = insn & 0x1F
            imm = (insn >> 5) & 0xFFFF
            hw = (insn >> 21) & 0x3
            regs[rd] = imm << (hw * 16)
            updated_rd = rd
        elif top9 == 0xF2800000:  # MOVK Xd
            rd = insn & 0x1F
            imm = (insn >> 5) & 0xFFFF
            hw = (insn >> 21) & 0x3
            if regs[rd] is not None:
                regs[rd] = (regs[rd] & ~(0xFFFF << (hw * 16)) & 0xFFFFFFFFFFFFFFFF) | (imm << (hw * 16))
                updated_rd = rd
        elif top9 == 0x72800000:  # MOVK Wd
            rd = insn & 0x1F
            imm = (insn >> 5) & 0xFFFF
            hw = (insn >> 21) & 0x3
            if regs[rd] is not None:
                regs[rd] = ((regs[rd] & ~(0xFFFF << (hw * 16))) | (imm << (hw * 16))) & 0xFFFFFFFF
                updated_rd = rd
        elif top9 == 0x92800000:  # MOVN Xd
            rd = insn & 0x1F
            imm = (insn >> 5) & 0xFFFF
            hw = (insn >> 21) & 0x3
            regs[rd] = (~(imm << (hw * 16))) & 0xFFFFFFFFFFFFFFFF
            updated_rd = rd
        elif (insn & 0x9F000000) == 0x90000000:  # ADRP
            rd = insn & 0x1F
            immlo = (insn >> 29) & 0x3
            immhi = (insn >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & 0x100000:
                imm -= 0x200000
            regs[rd] = (pc & ~0xFFF) + (imm << 12)
        elif (insn & 0xFF800000) == 0x91000000:  # ADD Xd, Xn, #imm12
            rd = insn & 0x1F
            rn = (insn >> 5) & 0x1F
            imm12 = (insn >> 10) & 0xFFF
            sh = (insn >> 22) & 1
            regs[rd] = ((regs[rn] + (imm12 << (12 if sh else 0))) & 0xFFFFFFFFFFFFFFFF) if regs[rn] is not None else None
        elif (insn & 0xFF800000) == 0xD1000000:  # SUB Xd, Xn, #imm12
            rd = insn & 0x1F
            rn = (insn >> 5) & 0x1F
            imm12 = (insn >> 10) & 0xFFF
            sh = (insn >> 22) & 1
            regs[rd] = ((regs[rn] - (imm12 << (12 if sh else 0))) & 0xFFFFFFFFFFFFFFFF) if regs[rn] is not None else None
        elif (insn & 0xFFE0FFE0) == 0xAA0003E0:  # MOV Xd, Xm
            rd = insn & 0x1F
            rm = (insn >> 16) & 0x1F
            regs[rd] = 0 if rm == 31 else regs[rm]
            updated_rd = rd
        elif (insn & 0xFFE0FFE0) == 0x2A0003E0:  # MOV Wd, Wm
            rd = insn & 0x1F
            rm = (insn >> 16) & 0x1F
            regs[rd] = 0 if rm == 31 else (regs[rm] & 0xFFFFFFFF if regs[rm] is not None else None)
            updated_rd = rd
        elif (insn & 0xFF800000) == 0xB2000000:  # ORR Xd, Xn, #imm
            rd = insn & 0x1F
            rn = (insn >> 5) & 0x1F
            bm = decode_bitmask_imm((insn >> 22) & 1, (insn >> 16) & 0x3F, (insn >> 10) & 0x3F)
            if bm is not None:
                base = 0 if rn == 31 else regs[rn]
                regs[rd] = (base | bm) if base is not None else None
                updated_rd = rd
            else:
                regs[rd] = None
        elif (insn & 0xFC000000) == 0x94000000:  # BL
            for r in (0, 1, 2, 3, 4, 5):
                maybe_record_small(regs[r], regs[r + 1])
            im = insn & 0x03FFFFFF
            if im & 0x02000000:
                im -= 0x04000000
            name = stub_map.get(pc + im * 4, "")
            if "18LocalizedStringKeyV0D13InterpolationV15literalCapacity" in name:
                in_interp = True
                parts = []
            elif in_interp and "appendLiteralyySSF" in name:
                s = decode_swift_str(regs[0], regs[1])
                parts.append(s if s is not None else "<?>")
            elif in_interp and "appendF0yySSF" in name:
                parts.append("%@")
            elif in_interp and "appendF0_9specifieryx_SSt" in name:
                spec = decode_swift_str(regs[1], regs[2]) or decode_swift_str(regs[2], regs[3])
                parts.append(spec if (spec and "%" in spec) else "%lld")
            elif in_interp and "18LocalizedStringKeyV19stringInterpolation" in name:
                full = "".join(parts)
                # Strip leading unresolved empty literal marker if clean otherwise
                if full.startswith("<?>") and full.count("<?>") == 1:
                    full = full[3:]
                if "<?>" not in full and is_clean_cjk_string(full):
                    interpolated.add(full)
                in_interp = False
                parts = []
            regs[:18] = [None] * 18
            continue
        elif (insn & 0xFC000000) == 0x14000000 or (insn & 0xFF000010) == 0x54000000 or insn == 0xD65F03C0:
            # B / B.cond / RET (functions returning a small String return in X0, X1)
            maybe_record_small(regs[0], regs[1])
            if insn == 0xD65F03C0:
                in_interp = False
            regs = [None] * 32
            continue
        elif is_csel:  # Paired CSEL selects 128-bit Swift small String (lo, hi) for true/false arms
            rd = insn & 0x1F
            rn = (insn >> 5) & 0x1F
            rm = (insn >> 16) & 0x1F
            recent_csels = [c for c in recent_csels if i - c[0] <= 6]
            for _ci, rn0, rm0 in recent_csels:
                maybe_record_small(regs[rn0], regs[rn])
                maybe_record_small(regs[rm0], regs[rm])
                maybe_record_small(regs[rn], regs[rn0])
                maybe_record_small(regs[rm], regs[rm0])
            recent_csels.append((i, rn, rm))
            regs[rd] = None
            continue
        elif (insn & 0xFFC00000) in (0xA9000000, 0xA9800000, 0xA8800000):  # STP Xt1, Xt2, [...]
            rt1 = insn & 0x1F
            rt2 = (insn >> 10) & 0x1F
            maybe_record_small(regs[rt1], regs[rt2])
            continue
        elif (insn & 0xFFC00000) in (0xA9400000, 0xA9C00000, 0xA8C00000):  # LDP Xt1, Xt2, [...]
            regs[insn & 0x1F] = None
            regs[(insn >> 10) & 0x1F] = None
            continue
        elif (insn & 0xBFC00000) in (0xB9400000, 0x39400000, 0x79400000) or (insn & 0xFFE00C00) == 0xF8400000:
            # LDR / LDUR overwrites Rt
            regs[insn & 0x1F] = None
            continue
        elif (insn & 0x7F000000) in (0x0B000000, 0x11000000, 0x4B000000, 0x51000000, 0x2A000000, 0x0A000000):
            # Generic ALU write invalidates Rd
            regs[insn & 0x1F] = None
            continue

    return {
        "cstrings": sorted(cstrings),
        "small_strings": sorted(small_strings - cstrings),
        "interpolated_keys": sorted(interpolated),
    }


def extract_ipa(ipa_path: Path, include_logs: bool = False) -> dict:
    with zipfile.ZipFile(ipa_path) as z:
        # Locate .app directory dynamically
        app_prefix = None
        for name in z.namelist():
            if name.startswith("Payload/") and ".app/Info.plist" in name:
                app_prefix = name.rsplit("Info.plist", 1)[0]
                break
        if not app_prefix:
            raise FileNotFoundError("Could not find Payload/*.app/Info.plist inside IPA")

        info = plistlib.loads(z.read(app_prefix + "Info.plist"))
        exec_name = info["CFBundleExecutable"]
        macho_data = z.read(app_prefix + exec_name)

        info_strings: dict[str, str] = {}
        for k, v in info.items():
            if isinstance(v, str) and is_clean_cjk_string(v):
                info_strings[k] = v

        manifest_groups: set[str] = set()
        manifest_path = app_prefix + "manifest.json"
        if manifest_path in z.namelist():
            try:
                manifest = json.loads(z.read(manifest_path).decode("utf-8"))
                if isinstance(manifest, list):
                    for item in manifest:
                        g = item.get("group") if isinstance(item, dict) else None
                        if isinstance(g, str) and is_clean_cjk_string(g):
                            manifest_groups.add(g)
            except Exception:
                pass

    macho_res = extract_from_macho(macho_data)

    all_set: set[str] = set()
    all_set.update(info_strings.values())
    all_set.update(manifest_groups)
    all_set.update(macho_res["cstrings"])
    all_set.update(macho_res["small_strings"])
    all_set.update(macho_res["interpolated_keys"])

    if not include_logs:
        all_set = {s for s in all_set if not is_debug_log(s)}

    return {
        "bundle_id": info.get("CFBundleIdentifier"),
        "version": info.get("CFBundleShortVersionString"),
        "build": info.get("CFBundleVersion"),
        "info_plist": info_strings,
        "manifest_groups": sorted(manifest_groups),
        "interpolated_keys": macho_res["interpolated_keys"],
        "counts": {
            "cstrings": len(macho_res["cstrings"]),
            "small_strings": len(macho_res["small_strings"]),
            "interpolated_keys": len(macho_res["interpolated_keys"]),
            "info_plist": len(info_strings),
            "manifest_groups": len(manifest_groups),
            "total_unique": len(all_set),
        },
        "strings": sorted(all_set),
    }


def main():
    ap = argparse.ArgumentParser(description="Extract Chinese UI strings from ZVStudio IPA")
    ap.add_argument("ipa", type=Path, help="Path to ZVStudio-unsigned.ipa")
    ap.add_argument("-o", "--output", type=Path, help="Write JSON output to file (default: stdout)")
    ap.add_argument("--include-logs", action="store_true", help="Include internal diagnostic log lines")
    args = ap.parse_args()

    result = extract_ipa(args.ipa, include_logs=args.include_logs)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8")
        print(f"Extracted {result['counts']['total_unique']} strings -> {args.output}", file=sys.stderr)
        print(json.dumps(result["counts"], indent=2), file=sys.stderr)
    else:
        print(text)


if __name__ == "__main__":
    main()
