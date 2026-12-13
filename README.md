# Embedded & Firmware Security Research

A working portfolio of firmware/embedded-security assessment, reusable analysis
tooling, and milestone-style security engineering documentation. Everything here
is built on **open-source, commercial, or academic targets** and is intended to
demonstrate transferable systems-security-engineering skills.

![Portfolio blueprint: three tracks, the reusable-skill funnel engine, and per-deliverable status](docs/portfolio-blueprint.svg)

> **Scope & ethics.** UNCLASSIFIED, publicly-available targets only. All firmware
> is acquired from vendors' public support sites. No proprietary, classified, or
> export-controlled (ITAR/EAR) technical data is reproduced or generated here.
> Vulnerability research follows coordinated disclosure — see
> [`docs/disclosure-policy.md`](docs/disclosure-policy.md). Firmware binaries are
> never redistributed in this repository (see `.gitignore`).

## What's here

This repo is organized around three tracks:

| Track | Focus | What lands here |
|-------|-------|-----------------|
| **1 — Vulnerability research** | Commercial embedded devices (SOHO routers) | Sanitized public writeups, CVEs, and the tooling that produced them |
| **2 — Security engineering docs** | Open embedded platforms | Threat models, hardening writeups, architecture + anti-tamper docs in USG methodology language |
| **3 — Reusable tooling** | Repeatable workflows | Claude Code Skills, Ghidra scripts, emulation configs, chart/diagram generators |

Deliverable status, the run-by-run ledger, and the competency each artifact evidences
are in [`docs/roadmap.md`](docs/roadmap.md).
How the repo works end to end (flow, code map, tests, open edges) is in [`docs/GUIDE.md`](docs/GUIDE.md).

## Repository map

```
docs/
  roadmap.md                  Deliverable status, Track 1 run ledger, competency coverage, what is next
  portfolio-blueprint.svg     One-image end-state blueprint (the banner above)
  NEXT-SESSION.md             Working restart notes (current thread + how to reproduce each run)
  disclosure-policy.md        Coordinated disclosure + legal/ethics scope
  track1-target-selection.md  Target choice: rubric + freshness pass + CVE-volume reorder
  track1-acquisition-runbook.md  Turnkey P1.1: acquire -> confirm SoC -> triage -> diff -> dedup
  track1-uas-run-plan.md      Run 4 plan: UAS/autonomy pivot — PX4 re-anchor + DDS novel-CVE hunt
  track2/
    secure-boot-root-of-trust.md                        RoT, verified/measured boot, keys, anti-tamper
    fpga-security-reference.md                          P6.1 FPGA secure config: bitstream auth/encryption, eFUSE/PUF keys, RoT into PL
    uas-autopilot-threat-model.md                       NIST SP 800-160 threat model (ArduPilot/PX4 + MAVLink)
    embedded-hardening-writeup.md                       Hardening a real Linux node -> 800-53/CMMC controls
    uas-mavlink-hardening.md                            Remediation for the capstone findings (signing, anti-replay, link encryption)
    milestone-security-architecture-and-anti-tamper.md  SRR->PRR gates, MBSE, DoD anti-tamper
    uas-capstone-assessment.md                          P5.1 hands-on MAVLink T&E vs SITL (executes the threat model)
    uas-gnss-spoofing-test-plan.md                      T2 GNSS-spoofing Cyber T&E plan (SITL sensor injection; pending run)
    uas-security-brief.html                             P6.3 leadership brief (self-contained slide deck; open in a browser)
.claude/skills/                Reusable Claude Code Skills (the assessment funnel)
  firmware-triage/             extract -> inventory -> sink-scan  (triage.sh, sink_scan.py, setup-tools.sh)
  binary-diff/                 version-to-version diff -> ranked candidates  (fw_diff.py)
  finding-to-vendor-report/    confirmed finding -> CVSS-scored PSIRT report  (cvss.py, make_report.py)
  finding-to-cve-writeup/      disclosed finding -> CVE JSON 5.1 + writeup  (make_cve.py, sanitize_check.py)
  security-dataviz/            analysis output -> briefing charts + diagrams  (chart.py, diagram.py)
tools/
  mavlink-sectest/             MAVLink security test harness for ArduPilot/PX4 SITL (P5.1 T&E)
  mavlink-signing/             P6.2 build spec: Rust MAVLink v2 signing module (closes T1/T5)
  run-checks.sh                Repo verification gate (also run in CI): lints, self-tests, link checks
  embargo-guard.sh             Git hooks that keep pre-disclosure material out of this public repo
  install-hooks.sh             Installs the guard's hooks (once per clone)
research/
  dlink-rtl819x/               Run 1 working area: acquisition log + hashes, the extract->diff
                               runner, and Ghidra headless diff scripts (n-day case study)
  zyxel-cpe/                   Run 2 working area: target notes + acquisition log — blocked at
                               acquisition (2026 patched CPE firmware is ISP-gated, not public)
  draytek-vigor/               Run 3 working area: Vigor300B fingerprint, diff sweep, dedup
                               ledger, reusable Ghidra scripts, and the code-level finding
                               deduped as an n-day (CVE-2024-45890)
                               (paperwork + tooling tracked; firmware blobs git-ignored)
  uas-autonomy/                Run 4 working area: known-territory dedup map, Micro-XRCE-DDS
                               Agent scope + hypotheses, fuzz harnesses (ucdr_fuzz, agent_fuzz,
                               xrce_probe) and a results write-up per campaign
fuzz/
  uboot-fit/                   U-Boot FIT parser fuzz target (P7.4): pinned v2026.07 sandbox built
                               with libFuzzer + ASan (real-crypto and --crypto-stub), fit_check_format()
                               + fit_config_verify() + verified-equals-booted oracle, CI seed replay,
                               n-day regressions (CVE-2021-27138, CVE-2026-46728), upstream checklist
                               (harness in place; CI replays fixed inputs; campaigns are local-only;
                               sources, corpora and results git-ignored)
writeups/
  dir-816l-hnap-soapaction-cmdinjection.md  Track 1 case study: patch-diffing rediscovers an
                               n-day unauth HNAP command injection (CVE-2015-2051 class)
  draytek-vigor300b-download_ovpn-cmdinjection.md  Track 1 case study: a silent fix leads to a
                               root command injection, deduped as CVE-2024-45890
```

## Reusable tooling (Claude Code Skills)

These Skills encode a repeatable firmware-assessment funnel so each analysis is
faster and more consistent than the last. They are plain, auditable
files — Markdown instructions plus small scripts with no exotic dependencies.

- **firmware-triage** — Turn a firmware image into a structured triage report:
  extract the filesystem, inventory sensitive files (keys/creds/certs/SUID),
  fingerprint binary architecture and endianness, and produce a ranked list of
  binaries that call dangerous C sinks. First stage of the funnel.
- **binary-diff** — Diff an older and newer firmware version to surface
  silently-patched or newly-introduced bugs: added/removed/changed files,
  dangerous-sink deltas per binary, "silent-fix" error-string tells, and a ranked
  candidate list that names which version likely holds the bug (points Ghidra/
  Diaphora at the right function). Vendor-agnostic; consumes triage output.
- **finding-to-vendor-report** — Turn a confirmed finding into a PSIRT-ready
  report: a CVSS v3.1 calculator (verified against NVD vectors), CWE mapping, a
  report assembler that fills the template from a finding file, and a
  coordinated-disclosure cover email. Automates scoring + drafting, not judgment.
- **finding-to-cve-writeup** — Turn a disclosed finding into a submittable CVE
  JSON 5.1 record (reusing the same finding file and CVSS score) and a
  methodology-forward public writeup, with a sanitization linter that blocks key
  material, unfilled placeholders, and weaponized payloads before publishing.
- **security-dataviz** — Briefing-grade, dependency-free visuals from analysis
  output: theme-aware SVG bar charts (ranked candidates; findings colored by CVSS
  band) and native mermaid diagrams (taint paths, disclosure timelines), plus a
  one-page briefing template. Defers palette/design theory to the `dataviz` skill.

A standalone tool supports the UAS capstone:

- **mavlink-sectest** (`tools/`) — a pymavlink test harness that runs the threat
  model's requirements as automated T&E against ArduPilot/PX4 SITL (signing,
  command injection, replay, cleartext telemetry, failsafe), benign and
  simulation-first. Its output feeds the report and dataviz skills.

## Status

The tooling funnel, the engineering-document set and the UAS capstone are **built**, and
four live Track 1 runs are recorded. Per-deliverable status is in
[`docs/roadmap.md`](docs/roadmap.md); the summary below is the narrative.

**Built**
- **Track 3 — five reusable Skills** (firmware-triage, binary-diff,
  finding-to-vendor-report, finding-to-cve-writeup, security-dataviz) plus the
  **mavlink-sectest** harness — the full acquire → triage → diff → report → CVE →
  visualize funnel, each verified end-to-end on synthetic fixtures.
- **Track 2 — the engineering documents**: the secure-boot / root-of-trust
  explainer, the NIST SP 800-160 UAS threat model, the 800-53 / CMMC hardening
  writeup, the milestone security architecture + anti-tamper approach, the FPGA security
  reference and a leadership brief — giving SSE competencies 1–7 real artifact coverage.
- **UAS capstone (P5.1)** — `mavlink-sectest` run against ArduPilot and PX4 SITL (stock link
  4 FAIL / 1 PASS on both), a signing before/after, and a Rust MAVLink v2 signing module
  (P6.2) as the build-side control:
  [`docs/track2/uas-capstone-assessment.md`](docs/track2/uas-capstone-assessment.md).
- **U-Boot FIT parser fuzz target (P7.4)** — harness in place; CI replays fixed inputs;
  campaigns are local-only. The pinned v2026.07 sandbox builds with libFuzzer + ASan
  (real-crypto and opt-in `--crypto-stub` variants, with `confirm.sh` and local `bench.sh`) and
  links `fit_check_format()`, `fit_config_verify()`, and a verified-equals-booted oracle on
  bootm's kernel, fdt, and ramdisk lookups; CI replays the committed seeds and two n-day regressions (the oracle
  fires on CVE-2021-27138 and CVE-2026-46728 before their fixes; P2's pinned 2026.07 is not
  affected by CVE-2026-46728);
  upstream submission checklist in [`UPSTREAM.md`](fuzz/uboot-fit/UPSTREAM.md):
  [`fuzz/uboot-fit/`](fuzz/uboot-fit/README.md).
- **Track 1 — three router runs, method proven end-to-end (each finding deduped as an n-day):**
  - **Run 1 — DIR-816L Rev B (D-Link, RTL819x MIPS-BE):** funnel exercised end-to-end
    on real vendor firmware — acquire → confirm SoC → diff the security patch → confirm
    in Ghidra → dedup. Rediscovered an unauthenticated HNAP `SOAPAction` OS command
    injection, dedup'd as an **n-day** (CVE-2015-2051 class). Case study:
    [`writeups/dir-816l-hnap-soapaction-cmdinjection.md`](writeups/dir-816l-hnap-soapaction-cmdinjection.md).
  - **Run 2 — Zyxel CPE:** fresh, active-CNA target, but **blocked at acquisition** —
    the 2026 patched CPE firmware is ISP-gated, so the fix is not provenance-acquirable
    to diff. Exposed the acquisition-feasibility gate that drove the run-3 re-pick.
  - **Run 3 — DrayTek Vigor300B (Linux/Comcerto, ARM-LE):** the funnel confirmed a
    finding at the code level, then **deduped it as an n-day**. Diffing the public
    `1.5.1.6 → 1.5.1.7` window surfaced a silent hardening of `mainfunction.cgi`; Ghidra
    decompilation + disassembly **confirmed a `download_ovpn` OS command injection** — an
    incomplete-blocklist sanitizer *bypass* that runs as **root** (post-auth
    operator/admin). On live re-check (2026-09-18) the endpoint proved to be already
    assigned as **CVE-2024-45890** (the same `download_ovpn` bug on the sibling
    Vigor3900); the initial "no matching CVE" read was a dedup miss (scoped to the 300B
    CVE list — the CVE is filed under the 3900). The 300B isn't in that CVE's CPE list, so
    what remains is a methodology case study + a possible CPE coverage-gap note, **not a
    new CVE**. Finding + evidence:
    [`research/draytek-vigor/finding-openvpn-cmdinjection.md`](research/draytek-vigor/finding-openvpn-cmdinjection.md).

**Remaining**
- **Track 1 — where a genuinely new CVE could still come from:** the DrayTek run 3 bug is
  an n-day (CVE-2024-45890), so the remaining upside is the **fan-out** — grep the same
  `download_ovpn` → `create_client_conf.sh` unquoted-args pattern across other Vigor models
  and look for a **still-supported, out-of-CPE, unpatched** one. Run 3 itself is closed out:
  the methodology case study is published at
  [`writeups/draytek-vigor300b-download_ovpn-cmdinjection.md`](writeups/draytek-vigor300b-download_ovpn-cmdinjection.md),
  and a CPE coverage-gap note to DrayTek (CVE-2024-45890 also affects the Vigor300B) was
  **sent 2026-09-21** ([`research/draytek-vigor/`](research/draytek-vigor/)); the vendor confirmed
  the 2960/300B/3900 share the 1.5.1.7 fix but declines the CVE edit as non-CNA, so vendor-side
  disclosure is closed and any CPE correction now routes to the CNA (MITRE). A runtime PoC on an
  owned/emulated ≤ 1.5.1.6 device would further substantiate the case study. See the top-priority
  "Next" list in [`docs/roadmap.md`](docs/roadmap.md). The personal reporting step in
  [`docs/disclosure-policy.md`](docs/disclosure-policy.md) §5 was handled first.
- **Run 4 — UAS / autonomy (in progress):** the Micro-XRCE-DDS Agent assessment. The dedup map
  and PX4 re-anchor are done; three coverage-guided fuzzing campaigns against the deserializer
  surface each ended in a documented clean negative, and the session-layer hypotheses are next.
  Plan: [`docs/track1-uas-run-plan.md`](docs/track1-uas-run-plan.md); results:
  [`research/uas-autonomy/`](research/uas-autonomy/known-territory.md).

## License

Tooling and documentation in this repository are MIT-licensed (see `LICENSE`).
