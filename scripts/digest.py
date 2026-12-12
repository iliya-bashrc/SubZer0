#!/usr/bin/env python3
"""Daily / weekly Telegram digest for SubZer0 (English).

Daily  (every day except Saturday): short text post with the CVEs that need action now (CISA KEV adds and
        priority-1 CVEs from the last ~24h). Quiet days post nothing.
Weekly (Saturday): a rendered summary card (photo) + caption covering the last 7 days.

Reads only the committed, hash-checked snapshot (public/snapshot). Needs TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID;
without them (or with --dry-run) it prints what it would post.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_site as bs  # noqa: E402
import digest_cards as cards  # noqa: E402
import drafts  # noqa: E402
import notify_slack  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SITE_URL = bs.SITE_URL
LIVE_EARLY = SITE_URL + "live/early.json"
CAPTION_MAX = 1024
TEXT_MAX = 3900
CHANNEL = "@RootAccessClub"
# Signature at the end of every post (Telegram links the @usernames by itself).
SIGN = f'\U0001F310 <a href="{SITE_URL}">SubZer0</a> \u00b7 \U0001F4E3 {CHANNEL} \u00b7 \U0001F916 @SubZer0Robot'


def clip(text: str, n: int) -> str:
    text = " ".join(str(text or "").replace("\u2026", " ").split())
    if len(text) <= n:
        return text
    cut = text[:n].rsplit(" ", 1)[0].rstrip(",;:.-(")
    return cut + "\u2026"


def visible_len(markup: str) -> int:
    """Telegram counts the caption limit on the rendered text, not on HTML tags or link targets."""
    return len(html.unescape(re.sub(r"<[^>]+>", "", markup)))


def period_dates(mode: str, now: datetime) -> list[str]:
    if mode == "weekly":  # the 7 full UTC days before the snapshot day (no half-filled last day)
        return [(now - timedelta(days=i)).date().isoformat() for i in range(1, 8)]
    return [(now - timedelta(days=i)).date().isoformat() for i in range(2)]  # daily: yesterday + today


def rank_key(row: list, ctx: dict) -> tuple:
    f = bs.facts(row, ctx)
    return (bs.priority(row, ctx), 0 if f["kev"] else 1, -f["c"], -f["e"])


def build_digest(rows: list[list], ctx: dict, mode: str, now: datetime) -> dict:
    dates = set(period_dates(mode, now))
    inside = [r for r in rows if str(r[6] or "")[:10] in dates]
    kev = sorted((r for r in inside if r[4]), key=lambda r: rank_key(r, ctx))
    p1 = sorted((r for r in inside if not r[4] and bs.priority(r, ctx) == 1), key=lambda r: rank_key(r, ctx))
    crit = [r for r in inside if r[2] == "critical"]
    pocs = [r for r in inside if bs.facts(r, ctx)["poc"] or bs.facts(r, ctx)["weap"]]
    top = sorted((r for r in inside if not r[4] and (bs.priority(r, ctx) == 1 or r[2] == "critical")),
                 key=lambda r: rank_key(r, ctx))
    return {
        "mode": mode,
        "dates": sorted(dates),
        "total": len(inside),
        "critical": len(crit),
        "high": sum(1 for r in inside if r[2] == "high"),
        "kev": kev,
        "p1": p1,
        "pocs": len(pocs),
        "top": top,
    }


def shard_facts(snapshot: Path, manifest: dict, dates: list[str]) -> tuple[dict[str, str], dict[str, str]]:
    """From the period's (hash-checked) day shards: CVE id -> "Vendor Product" for CISA KEV entries,
    and CVE id -> full (unclipped) title."""
    out: dict[str, str] = {}
    titles: dict[str, str] = {}
    for meta in manifest.get("days") or []:
        if not isinstance(meta, dict) or meta.get("date") not in dates:
            continue
        for rec in bs._read_verified(snapshot, meta) or []:
            if not isinstance(rec, dict) or not rec.get("id"):
                continue
            titles[rec["id"]] = str(rec.get("desc") or rec.get("title") or "")[:400]
            k = rec.get("kev")
            if isinstance(k, dict) and (k.get("vendor") or k.get("product")):
                v, prod = str(k.get("vendor") or "").strip(), str(k.get("product") or "").strip()
                name = prod if v and prod.lower().startswith(v.lower()) else " ".join(x for x in (v, prod) if x)
                out[rec["id"]] = name
    return out, titles


_STOP = r"(?=\s+[a-z(]|[,;:(]|\.(?:\s|$)|$)"
_NAME = r"([A-Z0-9][\w+/-]*(?:\.[\w+/-]+)*(?:\s+[A-Z0-9][\w+/-]*(?:\.[\w+/-]+)*){0,4})"
_PATTERNS = [
    re.compile(r"\bvulnerabilit(?:y|ies) (?:exists? )?in (?:the )?(?:affected \w+ of )?" + _NAME + _STOP),
    re.compile(r"\b(?:exists?|found|identified|discovered|issue) in (?:the )?(?:affected \w+ of )?" + _NAME + _STOP),
    re.compile(r"^(?:In |The )?" + _NAME + r"\s+(?:before|through|up to|prior to|versions?|\d)"),
]


def short_title(title: str) -> str | None:
    t = " ".join(str(title or "").replace("\u2026", " ").split())
    for pat in _PATTERNS:
        m = pat.search(t)
        if m and 2 < len(m.group(1)) <= 48 and not m.group(1).upper().startswith(("CVE", "A ", "AN ")):
            return m.group(1).strip().rstrip(".-/")
    return None


def label(r: list, ctx: dict, n: int) -> str:
    name = ctx.get("names", {}).get(r[0]) or short_title(ctx.get("titles", {}).get(r[0]) or r[1])
    return clip(name, n) if name else clip(r[1], n)


def _tags(r: list, ctx: dict) -> list[str]:
    f = bs.facts(r, ctx)
    tags = []
    if f["c"]:
        tags.append(f"{f['c']:.1f}")
    if f["weap"]:
        tags.append("weaponized")
    elif f["poc"]:
        tags.append("public PoC")
    if f["active"] and not f["kev"]:
        tags.append("exploited")
    return tags


def _line(r: list, ctx: dict, n: int = 70) -> str:
    tags = _tags(r, ctx)
    meta = f" <i>{html.escape(' · '.join(tags))}</i>" if tags else ""
    return (f'\u2022 <a href="{SITE_URL}cve/{r[0]}">{r[0]}</a>{meta}\n'
            f'   {html.escape(label(r, ctx, n))}')


def _span(d: dict) -> str:
    a, b = d["dates"][0], d["dates"][-1]
    fa, fb = datetime.fromisoformat(a), datetime.fromisoformat(b)
    if d["mode"] == "weekly":
        return f"{fa:%b %-d} \u2013 {fb:%b %-d}"
    return f"{fb:%a, %b %-d}"


def daily_text(d: dict, ctx: dict) -> str | None:
    if not d["kev"] and not d["p1"]:
        return None  # quiet day: nothing that needs action
    parts = [f"\U0001F4E1 <b>SubZer0 Daily</b> \u00b7 {_span(d)}",
             f"<i>{d['total']} new CVEs \u00b7 {d['critical']} critical \u00b7 {len(d['kev'])} added to CISA KEV</i>"]
    if d["kev"]:
        parts.append("\U0001F534 <b>Actively exploited (CISA KEV)</b>\n" + "\n".join(_line(r, ctx) for r in d["kev"][:4]))
    if d["p1"]:
        parts.append("\U0001F3AF <b>Patch now</b>\n" + "\n".join(_line(r, ctx) for r in d["p1"][:4]))
    more = len(d["kev"]) + len(d["p1"]) - min(4, len(d["kev"])) - min(4, len(d["p1"]))
    tail = f"+{more} more \u2192 " if more > 0 else "Full list \u2192 "
    parts.append(f"{tail}{SITE_URL}\n\n{SIGN}")
    return "\n\n".join(parts)[:TEXT_MAX]


def weekly_caption(d: dict, ctx: dict, early: list[str], week: int | None = None) -> str:
    wk = f"Week {week} \u00b7 " if week else ""
    head = [f"\U0001F4CA <b>SubZer0 Weekly</b> \u00b7 {wk}{_span(d)}",
            f"<i>{d['total']:,} new CVEs \u00b7 {d['critical']} critical \u00b7 {len(d['kev'])} added to KEV \u00b7 {d['pocs']} with public exploits</i>"]
    body = []
    if d["kev"]:
        body.append("\U0001F534 <b>Exploited this week</b>\n" + "\n".join(
            f'\u2022 <a href="{SITE_URL}cve/{r[0]}">{r[0]}</a> {html.escape(label(r, ctx, 50))}' for r in d["kev"][:4]))
    top = [r for r in d["top"] if r not in d["kev"]][:4]
    if top:
        body.append("\U0001F3AF <b>Top to patch</b>\n" + "\n".join(
            f'\u2022 <a href="{SITE_URL}cve/{r[0]}">{r[0]}</a> {html.escape(label(r, ctx, 50))}' for r in top))
    if early:
        body.append("\U0001F6A8 <b>Early warnings</b>: " + html.escape(", ".join(early[:4])))
    y, w, _ = datetime.now(timezone.utc).isocalendar()
    foot = f"\U0001F4C5 Full weekly recap \u2192 {SITE_URL}week/{y}-w{w:02d}\n\n{SIGN}"
    # Drop list items until the caption fits Telegram's 1024-char limit (visible text, tags included to be safe).
    while True:
        text = "\n\n".join(head + body + [foot])
        if visible_len(text) <= CAPTION_MAX or not body:
            return text
        last = body[-1].split("\n")
        body[-1:] = ["\n".join(last[:-1])] if len(last) > 2 else []


def early_doc(fetch=None) -> dict:
    try:
        if fetch:
            doc = fetch(LIVE_EARLY)
        else:
            req = urllib.request.Request(LIVE_EARLY, headers={"User-Agent": "SubZer0-digest"})
            with urllib.request.urlopen(req, timeout=15) as r:
                doc = json.loads(r.read(2_000_000))
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


def early_names(doc: dict) -> list[str]:
    return [str(e.get("name"))[:40] for e in doc.get("emerging") or [] if isinstance(e, dict) and e.get("name")]


def early_cve_names(doc: dict) -> dict[str, str]:
    """CVE id -> campaign nickname (PHP2Shell, ...) for named early-warning stories."""
    out: dict[str, str] = {}
    for e in doc.get("emerging") or []:
        if isinstance(e, dict) and e.get("name") and not str(e["name"]).startswith("CVE-"):
            for c in e.get("cves") or []:
                out.setdefault(str(c), str(e["name"])[:40])
    return out


# ------------------------------------------------------------------ card
def card_data(d: dict, ctx: dict, manifest: dict, edoc: dict) -> dict:
    """The small data set every banner theme draws from (details stay in the caption)."""
    last = datetime.fromisoformat(d["dates"][-1])
    week = last.isocalendar()[1]

    def item(r: list) -> dict:
        f = bs.facts(r, ctx)
        return {"id": r[0], "score": f["c"], "name": label(r, ctx, 42)}

    rest = [r for r in d["top"] if r not in d["kev"]]
    by_date = {m.get("date"): m for m in manifest.get("days") or [] if isinstance(m, dict)}
    days = []
    for ds in d["dates"]:
        m = by_date.get(ds) or {}
        days.append({"date": ds, "label": datetime.fromisoformat(ds).strftime("%a").upper(),
                     "count": int(m.get("count") or 0), "critical": int(m.get("critical") or 0)})
    spot, spot_cves = None, []
    for e in edoc.get("emerging") or []:
        if isinstance(e, dict) and e.get("name") and not str(e["name"]).startswith("CVE-"):
            spot, spot_cves = str(e["name"])[:24], [str(c) for c in e.get("cves") or []][:2]
            break
    return {"week": week, "span": _span(d), "total": d["total"], "critical": d["critical"], "high": d["high"],
            "kev": len(d["kev"]), "pocs": d["pocs"], "p1": len(d["p1"]),
            "top": [item(r) for r in (d["kev"][:1] + rest)[:3]], "kev_list": [item(r) for r in d["kev"][:3]],
            "days": days, "spotlight": spot, "spotlight_cves": spot_cves}


def card_html(data: dict, theme: str | None = None) -> tuple[str, str]:
    theme = theme or cards.pick_theme(data["week"], data["spotlight"])
    return theme, cards.render(theme, data)


def render_card(markup: str, out: Path) -> bool:
    browser = next((shutil.which(b) for b in ("google-chrome", "chromium", "chromium-browser") if shutil.which(b)), None)
    if not browser:
        return False
    with tempfile.TemporaryDirectory() as tmp:
        page = Path(tmp) / "card.html"
        page.write_text(markup, encoding="utf-8")
        try:
            subprocess.run([browser, "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
                            "--force-device-scale-factor=1", "--window-size=1600,900", "--virtual-time-budget=4000",
                            f"--screenshot={out}", page.as_uri()], check=True, timeout=90,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            return False
    return out.exists() and out.stat().st_size > 10_000


# ------------------------------------------------------------------ telegram
BOT_URL = "https://t.me/SubZer0Robot"


def buttons(*rows: list[tuple[str, str, str]]) -> dict:
    """Inline keyboard of URL buttons; style is "danger" (red), "success" (green), "primary" (blue) or "" (default)."""
    return {"inline_keyboard": [[{"text": t, "url": u, **({"style": s} if s else {})} for t, u, s in row] for row in rows if row]}


ALERTS_BTN = ("🔔 Alerts for your stack", f"{BOT_URL}?start=watch", "success")


def week_buttons() -> dict:
    y, w, _ = datetime.now(timezone.utc).isocalendar()
    return buttons([("📅 Read the weekly recap", f"{SITE_URL}week/{y}-w{w:02d}", "primary")], [ALERTS_BTN])


def daily_buttons() -> dict:
    return buttons([("🎯 Patch-now list", f"{SITE_URL}research?view=p1", "danger")], [ALERTS_BTN])


def tg_call(method: str, token: str, fields: dict, photo: Path | None = None) -> bool:
    return tg_result(method, token, fields, photo) is not None


def tg_result(method: str, token: str, fields: dict, photo: Path | None = None, status: list | None = None) -> dict | None:
    """Telegram call returning the result (None on failure); status, when given, receives the HTTP error code."""
    url = f"https://api.telegram.org/bot{token}/{method}"
    if photo is None:
        body = json.dumps(fields).encode()
        headers = {"Content-Type": "application/json"}
    else:
        b = uuid.uuid4().hex
        chunks = []
        for k, v in fields.items():
            v = json.dumps(v) if isinstance(v, (dict, list)) else v
            chunks.append(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
        chunks.append(f'--{b}\r\nContent-Disposition: form-data; name="photo"; filename="weekly.png"\r\n'
                      f"Content-Type: image/png\r\n\r\n".encode() + photo.read_bytes() + b"\r\n")
        chunks.append(f"--{b}--\r\n".encode())
        body = b"".join(chunks)
        headers = {"Content-Type": f"multipart/form-data; boundary={b}"}
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=body, headers=headers, method="POST"), timeout=60) as r:
            j = json.load(r)
            return (j.get("result") or {}) if j.get("ok") else None
    except urllib.error.HTTPError as exc:
        if status is not None:
            status.append(exc.code)
        try:
            print("digest: telegram error:", json.load(exc).get("description"), file=sys.stderr)
        except Exception:
            print(f"digest: telegram HTTP {exc.code}", file=sys.stderr)
        return None
    except Exception as exc:
        print(f"digest: telegram failed ({type(exc).__name__})", file=sys.stderr)
        return None


# ------------------------------------------------------------------ slack (channels connected with /slack in the bot)
def slack_report(mode: str, d: dict, ctx: dict, early: list[str] | None = None, week: int | None = None) -> dict | None:
    """The daily brief / weekly report for Slack channels connected with /slack (same data as the Telegram post)."""
    def rows(items: list[list], n: int = 5) -> list[tuple[str, str, str]]:
        return [(r[0], label(r, ctx, 70), " · ".join(_tags(r, ctx))) for r in items[:n]]
    if mode == "daily":
        if not d["kev"] and not d["p1"]:
            return None
        return notify_slack.digest_alert("daily", f"SubZer0 Daily · {_span(d)}",
                                         f"{d['total']} new CVEs · {d['critical']} critical · {len(d['kev'])} added to CISA KEV",
                                         [("\U0001F534 Actively exploited (CISA KEV)", rows(d["kev"], 4)), ("\U0001F3AF Patch now", rows(d["p1"], 4))],
                                         ("Full patch-now list \u2192", f"{SITE_URL}research?view=p1"))
    y, w, _ = datetime.now(timezone.utc).isocalendar()
    wk = f"Week {week} \u00b7 " if week else ""
    top = [r for r in d["top"] if r not in d["kev"]]
    return notify_slack.digest_alert("weekly", f"SubZer0 Weekly · {wk}{_span(d)}",
                                     f"{d['total']:,} new CVEs · {d['critical']} critical · {len(d['kev'])} added to KEV · {d['pocs']} with public exploits",
                                     [("\U0001F534 Exploited this week", rows(d["kev"])), ("\U0001F3AF Top to patch", rows(top))],
                                     ("\U0001F4C5 Read the full weekly recap \u2192", f"{SITE_URL}week/{y}-w{w:02d}"),
                                     note=("\U0001F6A8 Early warnings: " + ", ".join(early[:4])) if early else "")


def send_slack(mode: str, d: dict, ctx: dict, dry: bool, early: list[str] | None = None, week: int | None = None) -> None:
    try:
        payload = slack_report(mode, d, ctx, early, week)
        if payload:
            notify_slack.deliver(mode, payload, dry=dry)
    except Exception as exc:  # Slack is a bonus; the Telegram post must still go out
        print(f"digest: slack skipped ({type(exc).__name__})")


# ------------------------------------------------------------------ ☀️ morning brief for groups
MAX_GROUPS = 500


def brief_groups(cf_token: str, account: str) -> tuple[str | None, list[str]]:
    """Groups that turned the brief on in the bot (/daily on) are stored in KV as g:<chat id>."""
    import notify_telegram as nt  # lazy: notify_telegram imports this module
    ns = nt.kv_namespace(cf_token, account)
    if not ns:
        return None, []
    out, cursor = [], ""
    for _ in range(10):
        page = nt._cf(cf_token, f"/accounts/{account}/storage/kv/namespaces/{ns}/keys?prefix=g:&limit=1000" + (f"&cursor={cursor}" if cursor else ""))
        out += [k["name"][2:] for k in page.get("result") or [] if re.fullmatch(r"g:-\d{1,20}", str(k.get("name")))]
        cursor = (page.get("result_info") or {}).get("cursor") or ""
        if not cursor:
            break
    return ns, out[:MAX_GROUPS]


def share_with_groups(token: str, channel: str, message_id, text: str, groups=None, call=None) -> int:
    """Send the daily brief to every subscribed group. With a channel message_id it is forwarded instead
    (with a copy as fallback when forwarding is refused). Groups that removed the bot (403) are forgotten."""
    call = call or tg_result
    cf_token, account = os.environ.get("CLOUDFLARE_API_TOKEN", "").strip(), os.environ.get("CLOUDFLARE_ACCOUNT_ID", "").strip()
    ns = None
    if groups is None:
        if not cf_token or not re.fullmatch(r"[0-9a-f]{32}", account):
            return 0
        try:
            ns, groups = brief_groups(cf_token, account)
        except Exception as exc:
            print(f"digest: groups unavailable ({type(exc).__name__})")
            return 0
    sent = gone = 0
    for g in groups:
        status: list = []
        ok = message_id and call("forwardMessage", token, {"chat_id": g, "from_chat_id": channel, "message_id": message_id}, None, status) is not None
        if not ok and 403 not in status:
            ok = call("sendMessage", token, {"chat_id": g, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True,
                                             "reply_markup": daily_buttons()}, None, status) is not None
        sent += ok
        if not ok and 403 in status and ns:
            import notify_telegram as nt
            gone += nt.kv_delete(cf_token, account, ns, "g:" + g)
        time.sleep(0.05)
    print(f"digest: morning brief sent to {sent}/{len(groups)} groups, {gone} removed")
    return sent


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--snapshot", type=Path, default=ROOT / "public" / "snapshot")
    ap.add_argument("--mode", choices=["auto", "daily", "weekly"], default="auto")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--card-out", type=Path, default=None, help="where to keep the rendered weekly card")
    ap.add_argument("--theme", choices=cards.THEMES + ["all"], default=None,
                    help="force a banner theme (default: rotate); 'all' sends one card per theme for review")
    ap.add_argument("--chat", default="", help="send to this chat id instead of TELEGRAM_CHAT_ID (e.g. a private preview)")
    args = ap.parse_args()

    now = datetime.now(timezone.utc)
    mode = args.mode if args.mode != "auto" else ("weekly" if now.weekday() == 5 else "daily")
    manifest, rows, ctx = bs.load_index(args.snapshot)
    # Anchor the period on the snapshot time so a late cron run never shifts onto an empty "today".
    try:
        anchor = datetime.fromisoformat(str(manifest["generated_at"]).replace("Z", "+00:00"))
    except (KeyError, ValueError):
        anchor = now
    d = build_digest(rows, ctx, mode, anchor)
    edoc = early_doc()
    kev_map, ctx["titles"] = shard_facts(args.snapshot, manifest, d["dates"])
    ctx["names"] = {**early_cve_names(edoc), **kev_map}
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    preview = args.chat.strip()
    # Nothing goes to the channel automatically: the weekly recap is a draft for the owner, the daily goes to groups.
    chat = preview or drafts.admin_chat()
    dry = args.dry_run or not token or (mode == "weekly" and not chat)

    if mode == "daily":
        text = daily_text(d, ctx)
        if text is None:
            print("digest: quiet day, nothing to post")
            return 0
        if not preview:  # Slack channels that asked for the daily brief (a --chat preview never goes there)
            send_slack("daily", d, ctx, dry=args.dry_run)
        if dry:
            print(text)
            return 0
        if preview:
            res = tg_result("sendMessage", token, {"chat_id": preview, "text": text, "parse_mode": "HTML",
                                                   "disable_web_page_preview": True, "reply_markup": daily_buttons()})
            print("digest: daily preview sent" if res is not None else "digest: daily preview FAILED")
            return 0 if res is not None else 1
        share_with_groups(token, "", None, text)  # ☀️ morning brief: groups that asked for it, never the channel
        return 0

    early = early_names(edoc)
    data = card_data(d, ctx, manifest, edoc)
    caption = weekly_caption(d, ctx, early, data["week"])
    card = args.card_out or Path(tempfile.gettempdir()) / "subzer0-weekly.png"
    if args.theme == "all":  # review mode: one card per theme, short caption, never the rotation
        ok_all = True
        for t in cards.THEMES:
            out = card.with_name(f"subzer0-{t}.png")
            if not render_card(cards.render(t, data), out):
                print(f"digest: theme {t} not rendered")
                ok_all = False
                continue
            print(f"digest: theme {t} rendered at {out}")
            if not dry:
                ok_all &= tg_call("sendPhoto", token, {"chat_id": chat, "caption": f"Theme preview: {t}"}, photo=out)
        return 0 if ok_all else 1
    if not preview:  # Slack channels that asked for the weekly report get it right away (no owner draft step)
        send_slack("weekly", d, ctx, dry=args.dry_run, early=early, week=data["week"])
    buttons_ = week_buttons() if preview else drafts.draft_markup(week_buttons())
    theme, markup = card_html(data, args.theme)
    have_card = render_card(markup, card)
    print(f"digest: week {data['week']} theme {theme}")
    if dry:
        print(caption)
        print(f"digest: card {'rendered at ' + str(card) if have_card else 'not rendered'}")
        return 0
    if have_card:
        ok = tg_call("sendPhoto", token, {"chat_id": chat, "caption": caption, "parse_mode": "HTML", "reply_markup": buttons_}, photo=card)
    else:
        ok = tg_call("sendMessage", token, {"chat_id": chat, "text": caption, "parse_mode": "HTML",
                                            "disable_web_page_preview": True, "reply_markup": buttons_})
    print("digest: weekly drafted for the owner" if ok else "digest: weekly FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
