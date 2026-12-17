#!/usr/bin/env python3
"""Incrementally translate extracted Chinese strings to English using Gemini API.

Uses Python standard library only (no pip dependencies).
Reads an existing dictionary (translations/en.json), diffs against extracted
strings, sends ONLY missing keys to Gemini in small batches, validates printf /
Swift format placeholders (%@, %lld, %.1f, etc.), and writes back sorted JSON.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

PLACEHOLDER_RE = re.compile(r"%(?:%|(?:\d+\$)?[-+ #0]*(?:\d+)?(?:\.\d+)?(?:ll|l|hh|h)?[@duifFeEgGxXosc])")
CJK_RE = re.compile(r"[\u4e00-\u9fff]")

SYSTEM_PROMPT = """You are a senior iOS localization engineer translating "ZV Studio", a Sony ZV-E10 camera companion & film LUT photo editor iOS app, from Simplified Chinese to crisp, natural, native Apple iOS English.

STRICT RULES:
1. Return ONLY a valid JSON object mapping each input integer index string ("0", "1", ...) to its English translation string. No markdown fences, no commentary.
2. Keep UI labels concise so iOS buttons, tabs, pickers, and badges do not wrap unnecessarily.
3. Preserve ALL format placeholders EXACTLY as written (same count and exact specifier): %@, %lld, %ld, %d, %.1f, %.2f, %%, \\n, etc. Never convert %lld to %d.
4. Preserve leading/trailing spaces if the input is a concatenation fragment (e.g. " 张照片" -> " photos", " 分钟" -> " min", "已连接 · " -> "Connected · ").
5. Keep brand/technical terms intact: ZV Studio, Sony, ZV-E10, Wi-Fi, RAW, JPEG, HEIF, LUT, .cube, EXIF, ISO, EV, AWB, WB, AF-S, AF-C, DMF, MF, DRO, HDR, Histogram, LiveContainer.
6. Preserve DateFormatter pattern letters if the string is a date format (e.g. "yyyy年" -> "yyyy", "M月" -> "MMM", "M月d日" -> "MMM d").
7. Use standard Sony / photography English terminology:
   - 光圈优先 -> Aperture Priority (A 光圈优先 -> A Aperture Priority)
   - 快门优先 -> Shutter Priority (S 快门优先 -> S Shutter Priority)
   - 手动曝光 -> Manual Exposure (M 手动曝光 -> M Manual)
   - 程序自动 -> Program Auto (P 程序自动 -> P Program Auto)
   - 反转片 -> Slide Film | 彩色负片 -> Color Negative | 黑白 -> B&W
   - 滤镜 -> Filters | 调整 -> Adjust | 构图 -> Crop | 装饰 -> Frames
   - 遥控 -> Remote | 相册 / 我的图库 -> Library | 导入 -> Import | 设置 -> Settings
   - 暗部溢出 -> Shadow Clipping | 高光溢出 -> Highlight Clipping
   - 智能手机连接 -> Smartphone Connection
   - 拍立得 -> Polaroid | 旁轴 -> Rangefinder | 白边 -> White Border | 胶片 -> Film
   - 传输队列 -> Transfer Queue | 导出队列 -> Export Queue
"""


def placeholders_of(s: str) -> list[str]:
    return sorted(PLACEHOLDER_RE.findall(s))


def call_gemini(
    api_key: str,
    model: str,
    batch: list[str],
    max_retries: int = 5,
) -> dict[str, str]:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    indexed = {str(i): s for i, s in enumerate(batch)}
    payload = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [
            {
                "role": "user",
                "parts": [
                    {
                        "text": "Translate every value in this JSON object to English. Return a JSON object with the exact same numeric string keys:\n"
                        + json.dumps(indexed, ensure_ascii=False)
                    }
                ],
            }
        ],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
        },
    }
    body = json.dumps(payload).encode("utf-8")

    last_err: Exception | None = None
    for attempt in range(1, max_retries + 1):
        try:
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=120) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
            # Strip accidental markdown fence if model ignored responseMimeType
            if text.startswith("```"):
                text = re.sub(r"^```(?:json)?\s*", "", text)
                text = re.sub(r"\s*```$", "", text)
            parsed = json.loads(text)
            if not isinstance(parsed, dict):
                raise ValueError("Model output was not a JSON object")

            result: dict[str, str] = {}
            for i, src in enumerate(batch):
                val = parsed.get(str(i))
                if not isinstance(val, str) or not val:
                    continue
                # Verify printf/Swift format placeholders survived intact
                if placeholders_of(src) != placeholders_of(val):
                    print(
                        f"  [WARN] Placeholder mismatch for {src!r} -> {val!r}; skipping for retry",
                        file=sys.stderr,
                    )
                    continue
                result[src] = val
            return result
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", "ignore")[:300]
            last_err = RuntimeError(f"HTTP {e.code}: {err_body}")
            if e.code in (429, 500, 502, 503, 504):
                wait = min(60, 4 * (2 ** (attempt - 1)))
                print(f"  [RETRY {attempt}/{max_retries}] HTTP {e.code}, sleeping {wait}s...", file=sys.stderr)
                time.sleep(wait)
                continue
            raise last_err
        except Exception as e:
            last_err = e
            wait = min(30, 3 * attempt)
            print(f"  [RETRY {attempt}/{max_retries}] {e}, sleeping {wait}s...", file=sys.stderr)
            time.sleep(wait)

    raise RuntimeError(f"Gemini batch failed after {max_retries} attempts: {last_err}")


def main():
    ap = argparse.ArgumentParser(description="Incrementally translate new strings with Gemini API")
    ap.add_argument("--extracted", type=Path, required=True, help="JSON output from extract_strings.py")
    ap.add_argument("--dict", type=Path, required=True, help="Persistent translations/en.json path")
    ap.add_argument("--model", default=os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite"))
    ap.add_argument("--batch-size", type=int, default=80)
    ap.add_argument("--sleep", type=float, default=2.0, help="Delay between batches (seconds) for free-tier RPM")
    args = ap.parse_args()

    extracted = json.loads(args.extracted.read_text(encoding="utf-8"))
    source_strings: list[str] = extracted["strings"]

    if args.dict.exists():
        translations: dict[str, str] = json.loads(args.dict.read_text(encoding="utf-8"))
    else:
        translations = {}

    missing = [s for s in source_strings if s not in translations and CJK_RE.search(s)]
    print(f"Total extracted: {len(source_strings)} | Cached: {len(source_strings) - len(missing)} | Missing: {len(missing)}")

    if not missing:
        print("Nothing new to translate.")
        return

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        print("ERROR: GEMINI_API_KEY environment variable is required to translate missing strings.", file=sys.stderr)
        sys.exit(2)

    args.dict.parent.mkdir(parents=True, exist_ok=True)
    total_batches = (len(missing) + args.batch_size - 1) // args.batch_size
    translated_count = 0

    for idx in range(0, len(missing), args.batch_size):
        batch = missing[idx : idx + args.batch_size]
        bnum = idx // args.batch_size + 1
        print(f"Translating batch {bnum}/{total_batches} ({len(batch)} strings) via {args.model}...")
        res = call_gemini(api_key, args.model, batch)
        translations.update(res)
        translated_count += len(res)
        # Save after each batch so partial progress is never lost
        args.dict.write_text(
            json.dumps(dict(sorted(translations.items())), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        if bnum < total_batches and args.sleep > 0:
            time.sleep(args.sleep)

    # One targeted retry pass for any stragglers skipped due to placeholder mismatch or omission
    still_missing = [s for s in missing if s not in translations]
    if still_missing:
        print(f"Retrying {len(still_missing)} remaining strings in smaller batches...")
        for idx in range(0, len(still_missing), 25):
            batch = still_missing[idx : idx + 25]
            res = call_gemini(api_key, args.model, batch)
            translations.update(res)
            translated_count += len(res)
            args.dict.write_text(
                json.dumps(dict(sorted(translations.items())), ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            if idx + 25 < len(still_missing) and args.sleep > 0:
                time.sleep(args.sleep)

    final_missing = [s for s in source_strings if s not in translations and CJK_RE.search(s)]
    print(f"Done. Newly translated: {translated_count} | Still untranslated: {len(final_missing)}")


if __name__ == "__main__":
    main()
