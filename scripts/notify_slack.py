#!/usr/bin/env python3
"""Slack delivery for SubZer0 alerts (opt-in, self-service through @SubZer0Robot).

Anyone can connect a Slack channel from the bot: /slack <incoming-webhook URL> in a DM (or a group, admins only).
The worker (worker/bot.js) tests the webhook and stores it in the bot's KV as
    s:<telegram chat id> = {"u": "https://hooks.slack.com/services/...", "a": ["p1", "ew", "weekly"], "t": ms}
and the pipeline scripts call deliver() for each alert type:

    p1      newly "patch now" CVEs                    scripts/notify_telegram.py (6-hourly refresh)
    crit    newly published critical CVEs             scripts/notify_telegram.py
    ew      new P0 early warnings                      scripts/early_warning.py (every ~15 min)
    daily   daily brief (skipped on quiet days)        scripts/digest.py
    weekly  Saturday weekly report                     scripts/digest.py

Standard library only. Webhook URLs are secrets: they are never printed, and only https://hooks.slack.com/services/...
is ever contacted. A webhook Slack reports as gone (revoked, channel archived/deleted) is removed from KV and the
Telegram chat that added it is told. Does nothing when CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID are not set.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Iterable

SITE_URL = "https://iliya-bashrc.github.io/SubZer0/"
BOT_URL = "https://t.me/SubZer0Robot"
KINDS = ("p1", "crit", "ew", "daily", "weekly")  # keep in sync with SLACK_KINDS in worker/bot.js
DEFAULT_KINDS = ("p1", "ew", "weekly")
WEBHOOK_RE = re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,15}/B[A-Z0-9]{6,15}/[A-Za-z0-9]{20,40}")
GONE = {"invalid_token", "no_service", "no_team", "team_disabled", "channel_not_found", "channel_is_archived",
        "action_prohibited", "no_active_hooks", "posting_to_general_channel_denied"}
MAX_SUBS = 500
MAX_ITEMS = 10
FOOT = f"<{SITE_URL}|SubZer0> · <https://t.me/RootAccessClub|@RootAccessClub> · manage with /slack in <{BOT_URL}|@SubZer0Robot>"


def valid_webhook(url: str) -> bool:
    return bool(WEBHOOK_RE.fullmatch(str(url or "").strip()))


def esc(text) -> str:
    """Slack mrkdwn escaping (only &, <, > are special)."""
    return str(text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def clip(text, n: int) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[: n - 1].rstrip() + "\u2026"


def cve_link(cid: str) -> str:
    return f"<{SITE_URL}cve/{cid}|{cid}>"


# ------------------------------------------------------------------ messages (Block Kit + plain-text fallback)
def _payload(title: str, lines: list[str], fallback: str, button: tuple[str, str] | None = None) -> dict:
    blocks: list[dict] = [{"type": "header", "text": {"type": "plain_text", "text": clip(title, 150), "emoji": True}}]
    chunk = ""
    for line in lines:  # a section's text is limited to 3000 characters
        if len(chunk) + len(line) + 2 > 2900:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": chunk}})
            chunk = ""
        chunk = f"{chunk}\n\n{line}" if chunk else line
    if chunk:
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": chunk}})
    if button:
        blocks.append({"type": "actions", "elements": [{"type": "button", "text": {"type": "plain_text", "text": button[0], "emoji": True},
                                                        "url": button[1], "style": "danger"}]})
    blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": FOOT}]})
    return {"text": clip(fallback, 300), "blocks": blocks[:50], "unfurl_links": False, "unfurl_media": False}


def cve_line(cid: str, title: str, why: str = "", cvss=None) -> str:
    meta = " · ".join(x for x in (esc(why), f"CVSS {float(cvss):.1f}" if cvss else "") if x)
    return f"*{cve_link(cid)}* — {esc(clip(title, 140))}" + (f"\n_{meta}_" if meta else "")


def cve_alert(kind: str, items: list[tuple[str, str, str, float | None]]) -> dict:
    """items: (cve id, title, why, cvss). kind "p1" = newly patch now, "crit" = newly published critical."""
    n = len(items)
    if kind == "p1":
        title = f"\U0001F6A8 SubZer0 · {n} new to patch now"
        more = f"{SITE_URL}research?view=p1"
    else:
        title = f"\U0001F534 SubZer0 · {n} new critical CVE{'s' if n != 1 else ''}"
        more = f"{SITE_URL}research"
    lines = [cve_line(*i) for i in items[:MAX_ITEMS]]
    if n > MAX_ITEMS:
        lines.append(f"…and {n - MAX_ITEMS} more: <{more}|open the list>")
    fallback = f"{title}: " + ", ".join(i[0] for i in items[:5])
    return _payload(title, lines, fallback, ("\U0001F4C2 Open " + items[0][0], f"{SITE_URL}cve/{items[0][0]}") if items else None)


def early_alert(events: list[dict]) -> dict:
    """events: early_warning.py entries (name, title, cves, signals, sources)."""
    lines = []
    for e in events[:4]:
        ids = ", ".join(cve_link(c) for c in (e.get("cves") or [])[:3])
        src = ", ".join(str(s.get("n")) for s in (e.get("sources") or [])[:4] if isinstance(s, dict))
        sig = " · ".join(str(s) for s in e.get("signals") or [])
        lines.append(f"*Early warning: {esc(e.get('name'))}*\n{esc(clip(e.get('title'), 240))}"
                     + (f"\n{ids}" if ids else "") + (f"\n_{esc(sig)}{' — ' + esc(src) if src else ''}_" if sig or src else ""))
    title = f"\U0001F6A8 SubZer0 · early warning{'s' if len(events) > 1 else ''}"
    return _payload(title, lines, f"{title}: " + ", ".join(str(e.get("name")) for e in events[:4]))


def digest_alert(kind: str, head: str, stats: str, sections: list[tuple[str, list[tuple[str, str, str]]]], link: tuple[str, str],
                 note: str = "") -> dict:
    """Daily / weekly report. sections: (heading, [(cve id, label, tags)])."""
    lines = [f"_{esc(stats)}_"]
    for heading, rows in sections:
        if rows:
            lines.append(f"*{esc(heading)}*\n" + "\n".join(
                f"• {cve_link(cid)} {esc(clip(label, 80))}" + (f" _({esc(tags)})_" if tags else "") for cid, label, tags in rows))
    if note:
        lines.append(esc(clip(note, 400)))
    lines.append(f"<{link[1]}|{esc(link[0])}>")
    icon = "\U0001F4CA" if kind == "weekly" else "\U0001F4E1"
    return _payload(f"{icon} {head}", lines, f"{head} — {stats}")


# ------------------------------------------------------------------ subscribers (bot KV) and delivery
def load_subscribers(cf_token: str, account: str) -> tuple[str | None, list[tuple[str, str, set[str]]]]:
    """(namespace id, [(chat id, webhook url, kinds)]) from s:<chat> keys in the bot's KV."""
    import notify_telegram as nt  # lazy: shares the Cloudflare helpers
    ns = nt.kv_namespace(cf_token, account)
    if not ns:
        return None, []
    out: list[tuple[str, str, set[str]]] = []
    cursor = ""
    for _ in range(10):
        page = nt._cf(cf_token, f"/accounts/{account}/storage/kv/namespaces/{ns}/keys?prefix=s:&limit=1000" + (f"&cursor={cursor}" if cursor else ""))
        for k in page.get("result") or []:
            name = str(k.get("name") or "")
            if not re.fullmatch(r"s:-?\d{1,20}", name):
                continue
            try:
                doc = json.loads(nt._cf(cf_token, f"/accounts/{account}/storage/kv/namespaces/{ns}/values/{urllib.parse.quote(name)}", raw=True))
            except Exception:
                continue
            url = str(doc.get("u") or "").strip()
            kinds = {x for x in doc.get("a") or [] if x in KINDS}
            if valid_webhook(url) and kinds:
                out.append((name[2:], url, kinds))
        cursor = (page.get("result_info") or {}).get("cursor") or ""
        if not cursor or len(out) >= MAX_SUBS:
            break
    return ns, out[:MAX_SUBS]


def post(url: str, payload: dict) -> tuple[bool, int, str]:
    """POST to a Slack incoming webhook: (ok, HTTP status, Slack's error text). Waits out one short 429."""
    if not valid_webhook(url):
        return False, 0, "invalid_url"
    body = json.dumps(payload).encode()
    for attempt in range(2):
        req = urllib.request.Request(url, data=body, method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": "SubZer0-slack"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return True, r.status, ""
        except urllib.error.HTTPError as exc:
            try:
                why = exc.read(200).decode("utf-8", "replace").strip()
            except Exception:
                why = ""
            if exc.code == 429 and attempt == 0:
                try:
                    wait = int(exc.headers.get("Retry-After") or 0)
                except (TypeError, ValueError):
                    wait = 0
                if 0 < wait <= 30:
                    time.sleep(wait)
                    continue
            return False, exc.code, why
        except Exception as exc:
            return False, 0, type(exc).__name__
    return False, 429, "rate_limited"


def _tell_chat(chat: str, text: str) -> None:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        return
    body = json.dumps({"chat_id": chat, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True}).encode()
    try:
        req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=20).close()
    except Exception:
        pass


def deliver(kind: str, payload: dict, dry: bool = False, subs: Iterable[tuple[str, str, set[str]]] | None = None,
            send: Callable[[str, dict], tuple[bool, int, str]] | None = None) -> int:
    """Send one payload to every Slack channel subscribed to kind. Returns how many accepted it."""
    if kind not in KINDS:
        raise ValueError(kind)
    send = send or post
    cf_token, account = os.environ.get("CLOUDFLARE_API_TOKEN", "").strip(), os.environ.get("CLOUDFLARE_ACCOUNT_ID", "").strip()
    ns = None
    if subs is None:
        if not cf_token or not re.fullmatch(r"[0-9a-f]{32}", account):
            return 0
        try:
            ns, subs = load_subscribers(cf_token, account)
        except Exception as exc:
            print(f"slack: subscribers unavailable ({type(exc).__name__})")
            return 0
    targets = [(c, u) for c, u, kinds in subs if kind in kinds]
    if dry:
        print(f"[slack {kind} to {len(targets)} channel(s)]\n{payload.get('text')}")
        return 0
    sent = gone = 0
    for chat, url in targets:
        ok, code, why = send(url, payload)
        if ok:
            sent += 1
        elif code in (403, 404, 410) or why in GONE:  # revoked webhook or archived/deleted channel: stop trying
            if ns:
                import notify_telegram as nt
                if nt.kv_delete(cf_token, account, ns, "s:" + chat):
                    gone += 1
                    _tell_chat(chat, "\U0001F4AC <b>Slack disconnected</b>\nSlack no longer accepts the webhook you added "
                                     f"(<code>{why or code}</code>), so SubZer0 stopped sending there.\nSend /slack with a new webhook URL to reconnect.")
        time.sleep(0.2)
    print(f"slack: {kind} sent to {sent}/{len(targets)} channel(s), {gone} removed")
    return sent


if __name__ == "__main__":  # manual test: python scripts/notify_slack.py <webhook url>
    if len(sys.argv) != 2 or not valid_webhook(sys.argv[1]):
        sys.exit("usage: notify_slack.py https://hooks.slack.com/services/T…/B…/…")
    ok, code, why = post(sys.argv[1], _payload("\u2705 SubZer0 test", ["Slack delivery works."], "SubZer0 test message"))
    print("ok" if ok else f"failed: HTTP {code} {why}")
    sys.exit(0 if ok else 1)
