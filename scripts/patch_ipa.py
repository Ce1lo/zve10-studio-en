#!/usr/bin/env python3
"""Patch an unsigned ZVStudio IPA with English localization and runtime dylib.

Performs:
  1. Generates en.lproj/Localizable.strings & Base.lproj/Localizable.strings
     (plus %% variants for interpolated keys containing a literal %).
  2. Translates Info.plist NS*UsageDescription entries + creates en.lproj/InfoPlist.strings
     and sets CFBundleDevelopmentRegion="en" & CFBundleLocalizations=["en"].
  3. Bundles ZVStudioEN_dict.json (exact dictionary + curated dynamic fragment rules)
     for the runtime SwiftUI/UIKit translation dylib.
  4. Optionally embeds Frameworks/ZVStudioEN.dylib and appends LC_LOAD_WEAK_DYLIB
     (@rpath/ZVStudioEN.dylib) into the main Mach-O header zero-padding without
     shifting any segment/section offset.
  5. Removes any _CodeSignature directory and repacks an unsigned IPA preserving
     Unix executable permissions (0755) for LiveContainer / SideStore signing.
"""

from __future__ import annotations

import argparse
import json
import plistlib
import re
import struct
import zipfile
from pathlib import Path

CJK_RE = re.compile(r"[\u4e00-\u9fff]")
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
MH_MAGIC_64 = 0xFEEDFACF


def escape_strings_val(s: str) -> str:
    return (
        s.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def build_localizable_strings(translations: dict[str, str]) -> bytes:
    entries: dict[str, str] = {}
    for zh, en in translations.items():
        if not zh or not en:
            continue
        entries[zh] = en
        # SwiftUI LocalizedStringKey escapes a literal '%' following a format specifier as '%%'
        # e.g. "变焦位置 %lld%" -> runtime key "变焦位置 %lld%%". Emit both so lookup always hits.
        zh_esc = re.sub(r"(%(?:lld|ld|d|@|\.\d+f|f))%(?!%)", r"\1%%", zh)
        en_esc = re.sub(r"(%(?:lld|ld|d|@|\.\d+f|f))%(?!%)", r"\1%%", en)
        if zh_esc != zh and zh_esc not in entries:
            entries[zh_esc] = en_esc

    lines = ["/* Auto-generated English localization for ZV Studio */"]
    for k in sorted(entries.keys()):
        lines.append(f'"{escape_strings_val(k)}" = "{escape_strings_val(entries[k])}";')
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_runtime_dict(translations: dict[str, str]) -> bytes:
    """Build compact runtime dictionary for ZVStudioEN.dylib.

    - exact: full-string O(1) dictionary lookup (handles enums, WB names, LUT groups, statuses).
    - fragments: longest-first safe substring rules for dynamically formatted Swift Strings
      (e.g. "已连接 · 电量 85%", "自动重连第 2 次"). Excludes format-specifier templates and
      single-character ambiguous tokens so partial replacement never garbles text.
    """
    exact: dict[str, str] = {}
    frag_map: dict[str, str] = {}

    for zh, en in translations.items():
        if not zh or not en or not CJK_RE.search(zh):
            continue
        exact[zh] = en
        # Keep clean literal phrases/fragments without printf specifiers or newlines for dynamic fallback
        if "%" in zh or "\n" in zh or "\r" in zh:
            continue
        cjk_chars = CJK_RE.findall(zh)
        # Require >= 2 CJK chars (or a 1-CJK unit preceded by a space like " 张", " 秒", " 个", " 次", " 天")
        if len(cjk_chars) >= 2 or (len(cjk_chars) == 1 and len(zh) >= 2 and (zh[0] == " " or zh[-1] in "：:")):
            # Avoid replacing overly long diagnostic multi-sentence strings as substrings
            if len(zh) <= 48:
                frag_map[zh] = en

    # Sort fragments longest-first (by UTF-16/char length descending) so specific phrases match before shorter parts
    fragments = [[k, v] for k, v in sorted(frag_map.items(), key=lambda kv: (-len(kv[0]), kv[0]))]
    payload = {"exact": exact, "fragments": fragments}
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def inject_weak_dylib_load_command(macho_data: bytes, dylib_path: str) -> bytes:
    """Append LC_LOAD_WEAK_DYLIB into existing zero-padding after load commands."""
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from(
        "<IIIIIIII", macho_data, 0
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"Unsupported Mach-O magic: {hex(magic)}")

    off = 32
    min_sect_foff = 1 << 60
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", macho_data, off)
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", macho_data, off + 64)[0]
            soff = off + 72
            for _ in range(nsects):
                _addr, _size, foff = struct.unpack_from("<QQI", macho_data, soff + 32)
                if foff > 0 and foff < min_sect_foff:
                    min_sect_foff = foff
                soff += 80
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB):
            name_off = struct.unpack_from("<I", macho_data, off + 8)[0]
            existing = macho_data[off + name_off : off + cmdsize].split(b"\0")[0].decode("utf-8", "ignore")
            if existing == dylib_path:
                print(f"Load command already present for {dylib_path}; skipping injection.")
                return macho_data
        off += cmdsize

    header_end = 32 + sizeofcmds
    name_bytes = dylib_path.encode("utf-8") + b"\x00"
    # struct dylib_command = 24 bytes header + null-terminated path, padded to 8-byte boundary
    raw_len = 24 + len(name_bytes)
    cmdsize = (raw_len + 7) & ~7
    pad_len = cmdsize - raw_len

    free_pad = min_sect_foff - header_end
    if free_pad < cmdsize:
        raise RuntimeError(f"Not enough Mach-O header padding: need {cmdsize}B, have {free_pad}B")
    if any(b != 0 for b in macho_data[header_end : header_end + cmdsize]):
        raise RuntimeError("Mach-O header padding after load commands is non-zero; refusing unsafe overwrite")

    # struct dylib_command { cmd, cmdsize, name.offset(24), timestamp(2), current_version(0x10000), compat_version(0x10000) }
    lc_bytes = (
        struct.pack("<IIIIII", LC_LOAD_WEAK_DYLIB, cmdsize, 24, 2, 0x00010000, 0x00010000)
        + name_bytes
        + (b"\x00" * pad_len)
    )

    out = bytearray(macho_data)
    struct.pack_into("<II", out, 16, ncmds + 1, sizeofcmds + cmdsize)
    out[header_end : header_end + cmdsize] = lc_bytes
    print(f"Injected LC_LOAD_WEAK_DYLIB ({dylib_path}, {cmdsize}B) into Mach-O header (remaining pad: {free_pad - cmdsize}B)")
    return bytes(out)


def zip_info_with_mode(filename: str, unix_mode: int, date_time=(2026, 1, 1, 0, 0, 0)) -> zipfile.ZipInfo:
    zi = zipfile.ZipInfo(filename=filename, date_time=date_time)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3  # Unix
    zi.external_attr = ((0o100000 | unix_mode) & 0xFFFF) << 16
    return zi


def patch_ipa(
    input_ipa: Path,
    output_ipa: Path,
    dict_path: Path,
    overrides_path: Path | None = None,
    dylib_path: Path | None = None,
    dylib_install_name: str = "@rpath/ZVStudioEN.dylib",
):
    translations: dict[str, str] = json.loads(dict_path.read_text(encoding="utf-8"))
    if overrides_path and overrides_path.exists():
        overrides = json.loads(overrides_path.read_text(encoding="utf-8"))
        translations.update({k: v for k, v in overrides.items() if isinstance(v, str) and v})

    loc_strings_bytes = build_localizable_strings(translations)
    runtime_dict_bytes = build_runtime_dict(translations)

    output_ipa.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(input_ipa, "r") as zin:
        app_prefix = None
        for name in zin.namelist():
            if name.startswith("Payload/") and ".app/Info.plist" in name:
                app_prefix = name.rsplit("Info.plist", 1)[0]
                break
        if not app_prefix:
            raise FileNotFoundError("Could not find Payload/*.app/Info.plist inside input IPA")

        info = plistlib.loads(zin.read(app_prefix + "Info.plist"))
        exec_rel = app_prefix + info["CFBundleExecutable"]

        # Translate Info.plist strings & force English localization resolution
        infoplist_strings_lines = ["/* Auto-generated InfoPlist.strings (EN) */"]
        for k, v in list(info.items()):
            if isinstance(v, str) and CJK_RE.search(v):
                en = translations.get(v)
                if en:
                    info[k] = en
                    infoplist_strings_lines.append(f'"{escape_strings_val(k)}" = "{escape_strings_val(en)}";')
        info["CFBundleDevelopmentRegion"] = "en"
        info["CFBundleLocalizations"] = ["en"]
        new_info_bytes = plistlib.dumps(info, fmt=plistlib.FMT_BINARY)
        infoplist_strings_bytes = ("\n".join(infoplist_strings_lines) + "\n").encode("utf-8")

        injected_files = {
            app_prefix + "en.lproj/Localizable.strings": (loc_strings_bytes, 0o644),
            app_prefix + "Base.lproj/Localizable.strings": (loc_strings_bytes, 0o644),
            app_prefix + "en.lproj/InfoPlist.strings": (infoplist_strings_bytes, 0o644),
            app_prefix + "Base.lproj/InfoPlist.strings": (infoplist_strings_bytes, 0o644),
            app_prefix + "ZVStudioEN_dict.json": (runtime_dict_bytes, 0o644),
        }
        if dylib_path is not None:
            dylib_bytes = dylib_path.read_bytes()
            injected_files[app_prefix + "Frameworks/ZVStudioEN.dylib"] = (dylib_bytes, 0o755)

        with zipfile.ZipFile(output_ipa, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zout:
            for item in zin.infolist():
                name = item.filename
                # Strip old code signatures & any files we are replacing
                if "/_CodeSignature/" in name or name.endswith("/_CodeSignature") or name in injected_files:
                    continue
                if name == app_prefix + "Info.plist":
                    zi = zipfile.ZipInfo(name, item.date_time)
                    zi.compress_type = zipfile.ZIP_DEFLATED
                    zi.create_system = item.create_system
                    zi.external_attr = item.external_attr
                    zout.writestr(zi, new_info_bytes)
                elif name == exec_rel:
                    exec_bytes = zin.read(name)
                    if dylib_path is not None:
                        exec_bytes = inject_weak_dylib_load_command(exec_bytes, dylib_install_name)
                    zi = zipfile.ZipInfo(name, item.date_time)
                    zi.compress_type = zipfile.ZIP_DEFLATED
                    zi.create_system = 3
                    # Ensure 0755 executable permission is preserved
                    zi.external_attr = item.external_attr if (item.external_attr >> 16) & 0o111 else (((0o100755) & 0xFFFF) << 16)
                    zout.writestr(zi, exec_bytes)
                else:
                    raw = zin.read(name)
                    zi = zipfile.ZipInfo(name, item.date_time)
                    zi.compress_type = item.compress_type
                    zi.create_system = item.create_system
                    zi.external_attr = item.external_attr
                    zout.writestr(zi, raw)

            for rel_path, (content, mode) in injected_files.items():
                zout.writestr(zip_info_with_mode(rel_path, mode), content)

    print(f"Patched IPA written -> {output_ipa} ({output_ipa.stat().st_size:,} bytes)")


def main():
    ap = argparse.ArgumentParser(description="Patch ZVStudio IPA with EN localization and runtime dylib")
    ap.add_argument("--input", type=Path, required=True, help="Input unsigned IPA")
    ap.add_argument("--output", type=Path, required=True, help="Output localized unsigned IPA")
    ap.add_argument("--dict", type=Path, required=True, help="translations/en.json")
    ap.add_argument("--overrides", type=Path, default=None, help="Optional manual overrides JSON")
    ap.add_argument("--dylib", type=Path, default=None, help="Optional compiled arm64 ZVStudioEN.dylib")
    args = ap.parse_args()

    patch_ipa(
        input_ipa=args.input,
        output_ipa=args.output,
        dict_path=args.dict,
        overrides_path=args.overrides,
        dylib_path=args.dylib,
    )


if __name__ == "__main__":
    main()
