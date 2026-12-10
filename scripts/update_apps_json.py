#!/usr/bin/env python3
"""Update AltStore / SideStore / LiveContainer apps.json for ZV Studio (EN)."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path


def main():
    ap = argparse.ArgumentParser(description="Update apps.json for ZV Studio (EN)")
    ap.add_argument("--apps-json", type=Path, required=True, help="Path to repo apps.json")
    ap.add_argument("--repo", required=True, help="GitHub repo owner/name (e.g. Ce1lo/zve10-studio-en)")
    ap.add_argument("--version", required=True, help="App version without leading v (e.g. 0.1.35)")
    ap.add_argument("--tag", required=True, help="GitHub release tag (e.g. v0.1.35)")
    ap.add_argument("--ipa-name", default="ZVStudio-EN-unsigned.ipa")
    ap.add_argument("--size", type=int, required=True, help="Output IPA file size in bytes")
    ap.add_argument("--date", default=datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    ap.add_argument("--description", default=None, help="Release notes for this version")
    args = ap.parse_args()

    ver = args.version.lstrip("v")
    desc = args.description or f"ZV Studio {ver} (English build synced from upstream {args.tag})"
    latest_url = f"https://github.com/{args.repo}/releases/latest/download/{args.ipa_name}"
    tag_url = f"https://github.com/{args.repo}/releases/download/{args.tag}/{args.ipa_name}"
    source_url = f"https://raw.githubusercontent.com/{args.repo}/refs/heads/main/apps.json"
    icon_url = f"https://raw.githubusercontent.com/{args.repo}/refs/heads/main/icon.png"

    existing_versions: list[dict] = []
    if args.apps_json.exists():
        try:
            old = json.loads(args.apps_json.read_text(encoding="utf-8"))
            existing_versions = [
                v for v in old.get("apps", [{}])[0].get("versions", []) if v.get("version") != ver
            ]
        except Exception:
            existing_versions = []

    new_entry = {
        "version": ver,
        "date": args.date,
        "downloadURL": tag_url,
        "size": args.size,
        "localizedDescription": desc,
    }
    versions = [new_entry] + existing_versions[:19]

    data = {
        "name": "ZV Studio (EN)",
        "identifier": f"com.{args.repo.split('/')[0].lower()}.zvstudio.en.source",
        "sourceURL": source_url,
        "website": f"https://github.com/{args.repo}",
        "description": "ZV Studio (English) — Automated English localization build of ifeelok/zve10-studio-releases for Sony ZV-E10.",
        "iconURL": icon_url,
        "tintColor": "#FF9F0A",
        "featuredApps": ["com.ifeelok.zvstudio"],
        "apps": [
            {
                "name": "ZV Studio (EN)",
                "bundleIdentifier": "com.ifeelok.zvstudio",
                "developerName": "ifeelok (EN by Ce1lo)",
                "subtitle": "Sony ZV-E10 iOS Companion · English",
                "localizedDescription": (
                    "Automated English localization of ZV Studio (Sony ZV-E10 iOS companion).\n\n"
                    "Features:\n"
                    "• Direct camera Wi-Fi transfer (192.168.122.1) with photo timeline & batch import\n"
                    "• Photo Library & Film LUT editor with strength slider and press-and-hold original preview\n"
                    "• Import custom 3D LUTs (.cube) via Share Sheet / URL / JSON manifest\n"
                    "• Remote shutter & live camera parameter controls\n\n"
                    "Unsigned IPA designed for LiveContainer / SideStore (iOS 26/27)."
                ),
                "iconURL": icon_url,
                "tintColor": "#FF9F0A",
                "screenshotURLs": [],
                "version": ver,
                "versionDate": args.date,
                "versionDescription": desc,
                "downloadURL": latest_url,
                "size": args.size,
                "versions": versions,
            }
        ],
    }

    args.apps_json.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Updated {args.apps_json} -> version {ver} ({args.size:,} bytes)")


if __name__ == "__main__":
    main()
