# ZV Studio (English Auto-Sync)

Automated English localization pipeline for [ifeelok/zve10-studio-releases](https://github.com/ifeelok/zve10-studio-releases) (Sony ZV-E10 iOS companion app).

## LiveContainer / SideStore Source URL

Add this source URL in **LiveContainer** or **SideStore** to install and receive automatic English updates:

```text
https://raw.githubusercontent.com/Ce1lo/zve10-studio-en/refs/heads/main/apps.json
```

## How It Works

Because upstream source code (`ifeelok/zve10-studio`) is private, this repository watches `ifeelok/zve10-studio-releases` every 6 hours and runs a 2-tier localization build on every new release:

1. **String Extraction (`scripts/extract_strings.py`)**: Extracts Chinese UI strings from `Info.plist`, `manifest.json`, Mach-O `__TEXT,__cstring`, ARM64 inlined Swift small strings (`0xA1..0xAF`), and reconstructed SwiftUI `LocalizedStringKey` interpolation keys (`%lld`, `%@`).
2. **Incremental Gemini Translation (`scripts/translate_gemini.py`)**: Diffs against `translations/en.json` and sends **only newly added strings** to Gemini (`gemini-3.5-flash-lite` by default), validating format placeholders (`%@`, `%lld`, `%.1f`) before saving.
3. **2-Tier Packaging (`scripts/patch_ipa.py` + `tweak/`)**:
   - **Tier 1**: Injects `en.lproj` & `Base.lproj` `Localizable.strings`, `InfoPlist.strings`, and translated `Info.plist`.
   - **Tier 2**: Compiles a lightweight jailed `arm64` runtime translation dylib (`ZVStudioEN.dylib`) that rebinds SwiftUI `StringProtocol` GOT entries in `ZVStudio` (`Text`, `Label`, `Button`, `Section`, `LocalizedStringKey.StringInterpolation`) and swizzles UIKit/NSBundle display setters so dynamic strings are translated too.
4. **Auto Release**: Publishes `ZVStudio-EN-unsigned.ipa` (full 2-tier) + `ZVStudio-EN-strings-only-unsigned.ipa` (fallback) and updates `apps.json`.

## Setup (First Time)

1. Go to **Settings → Secrets and variables → Actions → New repository secret**.
2. Add **`GEMINI_API_KEY`** with your Google AI Studio API key (free tier works).
   - Optional: set repository variable **`GEMINI_MODEL`** (defaults to `gemini-3.5-flash-lite`).
3. Go to **Actions → Sync Upstream & Build English IPA → Run workflow** to trigger the first build.
4. To tweak any translation manually, edit `translations/overrides.json` and run the workflow with `force_rebuild: true`.
