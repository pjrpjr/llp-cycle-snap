# LLP-CYCLE-SNAP

Independent aviation engine Life-Limited Part (LLP) forensic verification suite — **100% client-side in-browser privacy (0 bytes uploaded)** plus an offline Python CLI.

**Live Interactive Tool:** https://pjrpjr.github.io/llp-cycle-snap/

## Four Deterministic Forensic Checks

1. **Regulatory SUP Screening (`SAIB 2026-11` / `UK CAA SUP` / `Trent 700`)**
   - Screens CSV/XLSX/TXT LLP manifests against all **625 serialized stolen parts** from `EASA OC-EASA-2026002221` / `FAA SAIB 2026-11` / `UK CAA SN-2026/004` (including 89 rotating LLPs: disks, spools, shafts, hubs across CFM56-5B, CFM56-7B, V2500, PW1100, RB211-535E4), **307 UK CAA SUP entries**, and **EASA `OC-EASA-2026008013`** (Rolls-Royce Trent 700 `SJ30820` / `SB/RR/T700/1402`).
   - Source PDF SHA-256: `e709eed482e5d0c77f23a448d13cbd784a5910c103b52d5ff5d885709b984977`.
2. **LLP Ledger Physics Audit**
   - Flags `TSN/CSN` swaps, decimal-drop errors, `CSN + Cycle Rem` limit drift, expired `Rem <= 0`, missing release certificate numbers, pre-2004 `JAA Form 1` tags, and duplicate serial numbers.
3. **FAA Form 8130-3 / EASA Form 1 PDF Tamper Forensics**
   - Targets the forgery mechanism documented in *R v Jose Zamora* (Southwark Crown Court, 23 Feb 2026, para. 42 — editable PDF templates + installed font files).
   - Flags editing-tool `/Producer` & `/Creator` signatures (`iLovePDF`, `Canva`, `Illustrator`, `Word`, `Nitro`, etc.), incremental `%%EOF` revisions, unsigned editable `/AcroForm` overlays, non-subset fonts, XMP date skew, stripped metadata, and generates pixel-level **Error Level Analysis (ELA)** PNG heatmaps via CLI (`--ela-out`).
4. **ADS-B Physical Flight-Cycle Lower-Bound Conservation**
   - Reconstructs physical ground -> airborne -> ground flight cycles from raw 0.5 Hz ADS-B Exchange public trace archives with per-day SHA-256 digests (`FC_ADSB_min <= FC_true`).

## Verified 2026 Benchmark Summary

- **45,140 live market lines screened** across 6 public 2026 Salvex CFM56/V2500 surplus manifests: `0` SAIB 2026-11 S/N collisions; Salvex `#183062791` (135 CFM56 LLPs) flagged `49` missing cert #s, `2` expired (`Rem=0`), and `3` `TSN/CSN` physics anomalies.
- **3 full 2026 ADS-B fleet audits** (1st-of-month raw ADSBx traces):
  - `EC-LXQ` (Iberia, A320-216SL, **CFM56-5B6**): 58 FC / 103.08 FH across 12 days (`1.78 FH/FC`, `~1,764 FC/yr`)
  - `N800NN` (American Airlines, B737-823/W, **CFM56-7B26**): 33 FC / 73.08 FH across 9 days (`2.21 FH/FC`, `~1,338 FC/yr`)
  - `EI-DWF` (Ryanair, B737-8AS/W, **CFM56-7B26**): 68 FC / 118.31 FH across 12 days (`1.74 FH/FC`, `~2,068 FC/yr`)
- **6 real public FAA Form 8130-3 PDFs audited**: 4 clean scans (`score=0`), 1 metadata-stripped scan (`score=10`), and 1 `iLovePDF`-processed seller-redacted CFM56-3C-1 tag (`score=35`, `MODERATE_TAMPER_RISK` — objective modification detection, not an allegation of fraud).

## Quickstart

```bash
python3 llp_cycle_snap.py screen path/to/llp_manifest.xlsx
python3 llp_cycle_snap.py audit-pdf path/to/8130-3.pdf --ela-out heatmap.png
python3 llp_cycle_snap.py run-benchmarks
```

## Contact / Commercial Audits

- **Free 1-engine / 10-tag blind pre-screen:** `panjinrun@gmail.com`
- **Offline CLI + Priority Audit Pack ($199)** · **Full Pre-Buy / Redelivery Dossier ($1,490)**

*Advisory technical tooling only. Does not replace FAA/EASA certifying staff release authority.*
