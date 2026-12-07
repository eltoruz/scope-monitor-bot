#!/usr/bin/env python3
"""
scope-monitor — deteksi program & aset scope HackerOne/Bugcrowd/Intigriti/
YesWeHack yang BARU.

Data publik (via arkadiyt/bounty-targets-data, di-update ~tiap jam) TIDAK
memuat timestamp, jadi "baru" tidak bisa ditentukan dari satu snapshot. Sebagai
gantinya tool ini menyimpan snapshot lokal dan MEM-BANDINGKAN tiap kali dijalankan:

  - program baru      : handle/slug yang belum pernah terlihat
  - aset baru         : domain/wildcard/URL baru pada program yang sudah ada
                        (sering luput dari hunter lain -> peluang bagus)

Jalankan on-demand, kapan saja. Tanpa server/daemon/notifikasi.

Contoh:
  ./scope_monitor.py                             # HackerOne, diff vs snapshot terakhir
  ./scope_monitor.py --platform bugcrowd         # versi Bugcrowd (program publik)
  ./scope_monitor.py --platform intigriti        # versi Intigriti (program publik)
  ./scope_monitor.py --platform yeswehack       # versi YesWeHack (program publik)
  ./scope_monitor.py --bounty-only               # hanya program yang bayar bounty
  ./scope_monitor.py --new-assets                # fokus ke aset baru pada program lama
  ./scope_monitor.py --snapshot-only             # simpan snapshot tanpa menampilkan diff
  ./scope_monitor.py --json                      # output JSON (buat piping)

Run pertama hanya membangun baseline (belum ada yang bisa dibandingkan).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DATA_SOURCES = {
    "hackerone": {
        "url": (
            "https://raw.githubusercontent.com/arkadiyt/"
            "bounty-targets-data/main/data/hackerone_data.json"
        ),
        "snapshot": "snapshot.json",
    },
    "bugcrowd": {
        "url": (
            "https://raw.githubusercontent.com/arkadiyt/"
            "bounty-targets-data/main/data/bugcrowd_data.json"
        ),
        "snapshot": "bugcrowd_snapshot.json",
    },
    "intigriti": {
        "url": (
            "https://raw.githubusercontent.com/arkadiyt/"
            "bounty-targets-data/main/data/intigriti_data.json"
        ),
        "snapshot": "intigriti_snapshot.json",
    },
    "yeswehack": {
        "url": (
            "https://raw.githubusercontent.com/arkadiyt/"
            "bounty-targets-data/main/data/yeswehack_data.json"
        ),
        "snapshot": "yeswehack_snapshot.json",
    },
}
STATE_DIR = Path(os.environ.get(
    "SCOPE_MONITOR_STATE_DIR",
    Path.home() / ".local" / "share" / "scope-monitor",
))

RESET, BOLD, GREEN, CYAN, YELLOW, DIM, RED = (
    "\033[0m", "\033[1m", "\033[32m", "\033[36m", "\033[33m", "\033[2m", "\033[31m",
)
REDACTED = "\u2588"


def fetch(url: str) -> list[dict]:
    req = urllib.request.Request(url, headers={"User-Agent": "scope-monitor/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp)


def h1_scope_assets(prog: dict, bounty_only: bool) -> list[str]:
    """Kumpulan identifier aset in-scope (URL/WILDCARD/DOMAIN)."""
    targets = (prog.get("targets") or {}).get("in_scope") or []
    out = []
    for t in targets:
        if bounty_only and not t.get("eligible_for_bounty"):
            continue
        ident = t.get("asset_identifier")
        atype = t.get("asset_type")
        if ident and atype in ("URL", "WILDCARD", "DOMAIN", "CIDR", "IP_ADDRESS"):
            out.append(ident)
    return sorted(set(out))


def bc_scope_assets(prog: dict, bounty_only: bool) -> list[str]:
    """Kumpulan identifier aset in-scope Bugcrowd (uri -> target -> ipAddress)."""
    targets = (prog.get("targets") or {}).get("in_scope") or []
    out = []
    for t in targets:
        for key in ("uri", "target", "ipAddress"):
            ident = (t.get(key) or "").strip()
            if ident and REDACTED not in ident:
                out.append(ident)
                break
    return sorted(set(out))


def intigriti_scope_assets(prog: dict, bounty_only: bool) -> list[str]:
    """Kumpulan identifier aset in-scope Intigriti (endpoint)."""
    targets = (prog.get("targets") or {}).get("in_scope") or []
    out = []
    for t in targets:
        ident = (t.get("endpoint") or "").strip()
        if ident and ident.lower() not in ("all", "out of scope"):
            out.append(ident)
    return sorted(set(out))


def ywh_scope_assets(prog: dict, bounty_only: bool) -> list[str]:
    """Kumpulan identifier aset in-scope YesWeHack (target)."""
    targets = (prog.get("targets") or {}).get("in_scope") or []
    out = []
    for t in targets:
        ident = (t.get("target") or "").strip()
        if ident:
            out.append(ident)
    return sorted(set(out))


def parse_hackerone(p: dict, bounty_only: bool) -> tuple[str, dict] | None:
    if p.get("submission_state") != "open":
        return None
    if bounty_only and not p.get("offers_bounties"):
        return None
    handle = p.get("handle")
    if not handle:
        return None
    return handle, {
        "name": p.get("name"),
        "url": p.get("url"),
        "offers_bounties": bool(p.get("offers_bounties")),
        "assets": h1_scope_assets(p, bounty_only),
    }


def parse_bugcrowd(p: dict, bounty_only: bool) -> tuple[str, dict] | None:
    url = (p.get("url") or "").rstrip("/")
    slug = url.rsplit("/", 1)[-1] if url else None
    if not slug:
        return None
    offers_bounty = bool(p.get("max_payout"))
    if bounty_only and not offers_bounty:
        return None
    return slug, {
        "name": (p.get("name") or "").strip(),
        "url": url,
        "offers_bounties": offers_bounty,
        "assets": bc_scope_assets(p, bounty_only),
    }


def parse_intigriti(p: dict, bounty_only: bool) -> tuple[str, dict] | None:
    if p.get("status") != "open":
        return None
    if p.get("confidentiality_level") != "public":
        return None
    company = (p.get("company_handle") or "").strip()
    handle = (p.get("handle") or "").strip()
    key = f"{company}/{handle}" if company and handle else (handle or p.get("id"))
    if not key:
        return None
    offers_bounty = bool((p.get("max_bounty") or {}).get("value"))
    if bounty_only and not offers_bounty:
        return None
    url = (p.get("url") or "").strip()
    if not url and company and handle:
        url = f"https://www.intigriti.com/programs/{company}/{handle}/detail"
    return key, {
        "name": (p.get("name") or "").strip(),
        "url": url,
        "offers_bounties": offers_bounty,
        "assets": intigriti_scope_assets(p, bounty_only),
    }


def parse_yeswehack(p: dict, bounty_only: bool) -> tuple[str, dict] | None:
    if p.get("disabled") or not p.get("public"):
        return None
    slug = (p.get("id") or "").strip()
    if not slug:
        return None
    max_bounty = p.get("max_bounty")
    offers_bounty = isinstance(max_bounty, (int, float)) and max_bounty > 0
    if bounty_only and not offers_bounty:
        return None
    return slug, {
        "name": (p.get("name") or "").strip(),
        "url": f"https://yeswehack.com/programs/{slug}",
        "offers_bounties": offers_bounty,
        "assets": ywh_scope_assets(p, bounty_only),
    }


PARSERS = {
    "hackerone": parse_hackerone,
    "bugcrowd": parse_bugcrowd,
    "intigriti": parse_intigriti,
    "yeswehack": parse_yeswehack,
}


def build_snapshot(data: list[dict], platform: str, bounty_only: bool) -> dict:
    """{id: {name, url, offers_bounties, assets: [...]}}"""
    parse = PARSERS[platform]
    snap = {}
    for p in data:
        parsed = parse(p, bounty_only)
        if parsed:
            key, info = parsed
            snap[key] = info
    return snap


def load_snapshot(path: Path) -> dict | None:
    if path.exists():
        try:
            return json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            return None
    return None


def save_snapshot(path: Path, snap: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(snap, indent=2, sort_keys=True))


def known_path_for(snapshot_path: Path) -> Path:
    name = snapshot_path.name
    if name == "snapshot.json":
        return snapshot_path.with_name("known.json")
    return snapshot_path.with_name(name.replace("_snapshot.json", "_known.json"))


def load_known(path: Path) -> set[str] | None:
    if path.exists():
        try:
            data = json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            return None
        if isinstance(data, list):
            return {str(x) for x in data}
        if isinstance(data, dict):
            return set(data)
    return None


def save_known(path: Path, known: set[str]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sorted(known), indent=2) + "\n")


def diff(old: dict, new: dict) -> tuple[list[str], dict[str, list[str]]]:
    """Kembalikan (program_baru, {handle_lama: [aset_baru...]})."""
    new_programs = [h for h in new if h not in old]
    new_assets = {}
    for h, cur in new.items():
        if h in old:
            added = sorted(set(cur["assets"]) - set(old[h].get("assets", [])))
            if added:
                new_assets[h] = added
    return sorted(new_programs), new_assets


def _chunks(text: str, size: int):
    while len(text) > size:
        cut = text.rfind("\n", 0, size)
        if cut <= 0:
            cut = size
        yield text[:cut]
        text = text[cut:].lstrip("\n")
    if text:
        yield text


def telegram_send(text: str) -> None:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        raise RuntimeError(
            "TELEGRAM_BOT_TOKEN dan TELEGRAM_CHAT_ID harus di-set untuk --telegram."
        )
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    for chunk in _chunks(text, 4000):
        payload = json.dumps({
            "chat_id": chat_id,
            "text": chunk,
            "disable_web_page_preview": True,
        }).encode()
        req = urllib.request.Request(
            url, data=payload, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                resp.read()
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")[:300]
            raise RuntimeError(f"Telegram HTTP {e.code}: {body}") from None
        except urllib.error.URLError as e:
            raise RuntimeError(f"Telegram error: {e.reason}") from None


def format_telegram_report(
    platform: str,
    new_programs: list[str],
    new_assets: dict[str, list[str]],
    new_snap: dict,
    show_progs: bool,
    show_assets: bool,
) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [f"scope-monitor [{platform}] {stamp}", ""]
    if show_progs and new_programs:
        lines.append(f"== {len(new_programs)} PROGRAM BARU ==")
        for h in new_programs:
            p = new_snap[h]
            kind = "bounty" if p["offers_bounties"] else "VDP"
            lines.append(f"{h} ({kind}, {len(p['assets'])} aset)")
            lines.append(f"  {p['name']}  {p['url']}")
            for a in p["assets"]:
                lines.append(f"    - {a}")
        lines.append("")
    if show_assets and new_assets:
        total_assets = sum(len(v) for v in new_assets.values())
        lines.append(f"== {total_assets} ASET BARU di {len(new_assets)} program lama ==")
        for h, added in new_assets.items():
            p = new_snap[h]
            lines.append(f"{h}  {p['url']}")
            for a in added:
                lines.append(f"    + {a}")
        lines.append("")
    return "\n".join(lines).strip()


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Deteksi program/aset baru (HackerOne/Bugcrowd/Intigriti/"
                    "YesWeHack) via diff snapshot.")
    ap.add_argument("--platform", choices=sorted(DATA_SOURCES), default="hackerone",
                    help="Sumber data (default: hackerone).")
    ap.add_argument("--bounty-only", action="store_true",
                    help="Hanya program/aset eligible bounty (per-aset bila data mendukung).")
    ap.add_argument("--new-assets", action="store_true",
                    help="Tampilkan HANYA aset baru pada program yang sudah ada.")
    ap.add_argument("--new-programs", action="store_true",
                    help="Tampilkan HANYA program yang benar-benar baru.")
    ap.add_argument("--snapshot-only", action="store_true",
                    help="Perbarui snapshot tanpa menampilkan diff.")
    ap.add_argument("--json", action="store_true", help="Output JSON.")
    ap.add_argument("--telegram", action="store_true",
                    help="Kirim ringkasan ke Telegram (env TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID).")
    ap.add_argument("--no-color", action="store_true", help="Matikan warna.")
    args = ap.parse_args()

    source = DATA_SOURCES[args.platform]
    snapshot_path = STATE_DIR / source["snapshot"]
    known_path = known_path_for(snapshot_path)

    if args.no_color or not sys.stdout.isatty():
        globals().update(RESET="", BOLD="", GREEN="", CYAN="", YELLOW="", DIM="", RED="")

    try:
        data = fetch(source["url"])
    except Exception as e:  # noqa: BLE001
        print(f"Gagal mengambil data: {e}", file=sys.stderr)
        return 1

    new_snap = build_snapshot(data, args.platform, args.bounty_only)
    old_snap = load_snapshot(snapshot_path)
    known = load_known(known_path)
    if known is None:
        # Migrasi: program yang sudah ada dianggap pernah terlihat supaya
        # tidak dilaporkan sebagai "baru" saat file known belum ada.
        known = set(old_snap or {}) | set(new_snap)

    if old_snap is None:
        save_snapshot(snapshot_path, new_snap)
        save_known(known_path, known)
        print(f"{YELLOW}Baseline dibuat: {len(new_snap)} program tersimpan.{RESET}")
        print(f"{DIM}Jalankan lagi nanti untuk melihat program/aset baru.{RESET}")
        return 0

    if args.snapshot_only:
        save_snapshot(snapshot_path, new_snap)
        save_known(known_path, known)
        print(f"{DIM}Snapshot diperbarui ({len(new_snap)} program).{RESET}")
        return 0

    new_programs_all, new_assets = diff(old_snap, new_snap)
    new_programs = [h for h in new_programs_all if h not in known]
    known.update(new_snap)

    show_progs = not args.new_assets
    show_assets = not args.new_programs
    total = (len(new_programs) if show_progs else 0) + (len(new_assets) if show_assets else 0)

    def notify() -> bool:
        if not args.telegram or total == 0:
            return True
        message = format_telegram_report(
            args.platform, new_programs, new_assets, new_snap, show_progs, show_assets
        )
        try:
            telegram_send(message)
        except RuntimeError as e:
            print(f"{RED}Gagal kirim Telegram: {e}{RESET}", file=sys.stderr)
            return False
        return True

    if args.json:
        out = {
            "new_programs": [{"handle": h, **new_snap[h]} for h in new_programs] if show_progs else [],
            "new_assets": [{"handle": h, "added": a, "url": new_snap[h]["url"]}
                           for h, a in new_assets.items()] if show_assets else [],
        }
        print(json.dumps(out, indent=2))
        if not notify():
            return 1
        save_snapshot(snapshot_path, new_snap)
        save_known(known_path, known)
        return 0

    if total == 0:
        print(f"{DIM}Tidak ada perubahan sejak snapshot terakhir.{RESET}")
        save_snapshot(snapshot_path, new_snap)
        save_known(known_path, known)
        return 0

    if show_progs and new_programs:
        print(f"{BOLD}{GREEN}== {len(new_programs)} PROGRAM BARU =={RESET}\n")
        for h in new_programs:
            p = new_snap[h]
            bounty = f"{GREEN}$bounty{RESET}" if p["offers_bounties"] else f"{DIM}VDP{RESET}"
            print(f"{CYAN}{h:<24}{RESET} {bounty}  {DIM}{len(p['assets'])} aset{RESET}")
            print(f"  {p['name']}  {DIM}{p['url']}{RESET}")
            for a in p["assets"]:
                print(f"    {DIM}- {a}{RESET}")
        print()

    if show_assets and new_assets:
        total_assets = sum(len(v) for v in new_assets.values())
        print(f"{BOLD}{YELLOW}== {total_assets} ASET BARU di {len(new_assets)} program lama =={RESET}\n")
        for h, added in new_assets.items():
            p = new_snap[h]
            print(f"{CYAN}{h:<24}{RESET} {DIM}{p['url']}{RESET}")
            for a in added:
                print(f"    {GREEN}+ {a}{RESET}")
        print()

    if not notify():
        return 1
    save_snapshot(snapshot_path, new_snap)
    save_known(known_path, known)
    return 0


if __name__ == "__main__":
    sys.exit(main())
