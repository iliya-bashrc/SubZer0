import io
import json
import os
import re
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_site  # noqa: E402
import digest  # noqa: E402
import early_warning  # noqa: E402
import notify_slack as ns  # noqa: E402
import notify_telegram as nt  # noqa: E402

# Fake webhook, assembled at run time so no literal Slack-webhook-shaped string sits in the repo (secret scanning).
HOOK = "https://hooks.slack.com/" + "services/" + "T0ABCDEF1/" + "B0ABCDEF2/" + "abcdefghijklmnopqrstuvwx"
CF = {"CLOUDFLARE_API_TOKEN": "t", "CLOUDFLARE_ACCOUNT_ID": "a" * 32}


def row(cid, title, kev=1, cvss=9.8):
    return [cid, title, "critical", cvss, kev, 0.5, "2026-10-24", "", "Acme"]


class WebhookTests(unittest.TestCase):
    def test_only_slack_incoming_webhooks_are_accepted(self):
        self.assertTrue(ns.valid_webhook(HOOK))
        self.assertTrue(ns.valid_webhook(" " + HOOK + " "))
        for bad in ("", HOOK.replace("https", "http"), HOOK.replace("hooks.slack.com", "hooks.slack.com.evil.test"),
                    HOOK + "/x", HOOK + "?a=1", "https://hooks.slack.com/triggers/T0ABCDEF1/1/abc",
                    HOOK.replace("hooks.slack.com", "evil.test")):
            self.assertFalse(ns.valid_webhook(bad), bad)

    def test_post_never_contacts_anything_but_slack(self):
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("must not call")):
            self.assertEqual(ns.post("https://example.com/x", {"text": "hi"}), (False, 0, "invalid_url"))

    def test_post_reports_slack_errors(self):
        err = urllib.error.HTTPError(HOOK, 404, "Not Found", {}, io.BytesIO(b"no_service"))
        with mock.patch("urllib.request.urlopen", side_effect=err):
            self.assertEqual(ns.post(HOOK, {"text": "x"}), (False, 404, "no_service"))

    def test_alert_types_and_site_match_the_bot(self):
        js = (ROOT / "worker/bot.js").read_text(encoding="utf-8")
        kinds = re.search(r"const SLACK_KINDS = \[(.*?)\];", js).group(1)
        self.assertEqual(tuple(re.findall(r"\['(\w+)',", kinds)), ns.KINDS)
        self.assertEqual(re.search(r"const SLACK_DEFAULT = \[(.*?)\];", js).group(1).replace("'", "").replace(" ", "").split(","),
                         list(ns.DEFAULT_KINDS))
        self.assertIn(ns.WEBHOOK_RE.pattern.replace("/", "\\/"), js)
        self.assertEqual(ns.SITE_URL, build_site.SITE_URL)


class MessageTests(unittest.TestCase):
    def test_cve_alert_escapes_and_links(self):
        items = [(f"CVE-2026-{i}", "<script> & stuff", "on CISA KEV", 9.8) for i in range(13)]
        p = ns.cve_alert("p1", items)
        body = json.dumps(p)
        self.assertIn("13 new to patch now", p["blocks"][0]["text"]["text"])
        self.assertIn("&lt;script&gt; &amp; stuff", body)
        self.assertNotIn("<script>", body)
        self.assertIn(f"<{ns.SITE_URL}cve/CVE-2026-0|CVE-2026-0>", body)
        self.assertIn("and 3 more", body)
        self.assertLessEqual(len(p["blocks"]), 50)
        for b in p["blocks"]:
            if b["type"] == "section":
                self.assertLessEqual(len(b["text"]["text"]), 3000)
        self.assertTrue(p["text"])  # notification fallback
        self.assertIn("new critical", ns.cve_alert("crit", items[:1])["blocks"][0]["text"]["text"])

    def test_early_alert(self):
        p = ns.early_alert([{"name": "PHP2Shell", "title": "RCE in PHP", "cves": ["CVE-2026-1"], "signals": ["RCE"],
                             "sources": [{"n": "CISA"}, {"n": "SANS ISC"}]}])
        body = json.dumps(p)
        self.assertIn("Early warning: PHP2Shell", body)
        self.assertIn("CISA, SANS ISC", body)


class DeliverTests(unittest.TestCase):
    def test_no_cloudflare_no_op(self):
        with mock.patch.dict(os.environ, {"CLOUDFLARE_API_TOKEN": "", "CLOUDFLARE_ACCOUNT_ID": ""}), \
                mock.patch.object(ns, "load_subscribers", side_effect=AssertionError("must not call")):
            self.assertEqual(ns.deliver("p1", {"text": "x"}), 0)

    def test_only_subscribed_kinds_and_dry_run(self):
        subs = [("1", HOOK, {"p1"}), ("2", HOOK + "2"[:0], {"weekly"}), ("3", HOOK, {"p1", "ew"})]
        sent = []
        n = ns.deliver("p1", {"text": "x"}, subs=subs, send=lambda u, p: (sent.append(u) or (True, 200, "")))
        self.assertEqual((n, len(sent)), (2, 2))
        with mock.patch.object(ns.time, "sleep"):
            self.assertEqual(ns.deliver("ew", {"text": "x"}, dry=True, subs=subs, send=lambda u, p: self.fail("dry")), 0)
        with self.assertRaises(ValueError):
            ns.deliver("nope", {})

    def test_gone_webhooks_are_removed_and_the_chat_is_told(self):
        subs = [("7", HOOK, {"p1"}), ("8", HOOK, {"p1"}), ("9", HOOK, {"p1"})]
        answers = iter([(False, 404, "no_service"), (False, 400, "invalid_payload"), (True, 200, "")])
        with mock.patch.dict(os.environ, CF), mock.patch.object(ns, "load_subscribers", return_value=("ns", subs)), \
                mock.patch.object(nt, "kv_delete", return_value=True) as drop, mock.patch.object(ns, "_tell_chat") as tell, \
                mock.patch.object(ns.time, "sleep"):
            n = ns.deliver("p1", {"text": "x"}, send=lambda u, p: next(answers))
        self.assertEqual(n, 1)
        drop.assert_called_once_with("t", "a" * 32, "ns", "s:7")  # 400 = our payload, never drop for it
        self.assertEqual(tell.call_args[0][0], "7")
        self.assertNotIn(HOOK, tell.call_args[0][1])

    def test_load_subscribers_skips_bad_entries(self):
        docs = {"s:1": {"u": HOOK, "a": ["p1", "junk"]}, "s:2": {"u": "https://evil.test/x", "a": ["p1"]}, "s:3": {"u": HOOK, "a": []}}

        def cf(token, path, raw=False):
            if "/keys?" in path:
                return {"result": [{"name": k} for k in [*docs, "w:1", "s:abc"]], "result_info": {}}
            return json.dumps(docs[path.rsplit("/", 1)[-1].replace("%3A", ":")]).encode()
        with mock.patch.object(nt, "kv_namespace", return_value="ns"), mock.patch.object(nt, "_cf", side_effect=cf):
            ns_id, subs = ns.load_subscribers("t", "a" * 32)
        self.assertEqual(ns_id, "ns")
        self.assertEqual(subs, [("1", HOOK, {"p1"})])


class PipelineTests(unittest.TestCase):
    def test_refresh_sends_patch_now_and_critical(self):
        seen = []
        with mock.patch.object(ns, "deliver", side_effect=lambda kind, payload, dry=False: seen.append((kind, payload, dry))):
            nt.send_slack([row("CVE-2026-1", "Fortinet bug")], [row("CVE-2026-2", "Crit", 0, 9.1), row("CVE-2026-3", "Crit", 0, 9.9)], {}, dry=False)
            nt.send_slack([], [], {}, dry=False)
        self.assertEqual([k for k, _, _ in seen], ["p1", "crit"])
        self.assertIn("CVE-2026-3", seen[1][1]["text"].split(",")[0])  # most severe first

    def test_slack_failure_never_breaks_telegram(self):
        with mock.patch.object(ns, "deliver", side_effect=RuntimeError("boom")):
            nt.send_slack([row("CVE-2026-1", "x")], [], {}, dry=False)
            digest.send_slack("daily", {"kev": [row("CVE-2026-1", "x")], "p1": [], "total": 1, "critical": 1, "dates": ["2026-10-24"], "mode": "daily"}, {}, dry=False)

    def test_early_warning_p0_goes_to_slack_once(self):
        e = {"key": "k1", "level": "p0", "name": "X", "title": "t", "cves": [], "signals": [], "sources": []}
        self.assertEqual(early_warning.new_p0({"emerging": [e]}, {}), [])  # first run never floods
        self.assertEqual(early_warning.new_p0({"emerging": [e]}, {"emerging": [e]}), [])
        self.assertEqual(early_warning.new_p0({"emerging": [e, {**e, "key": "k2", "level": "p1"}]}, {"emerging": []}), [e])
        with mock.patch.object(ns, "deliver", return_value=1) as d:
            self.assertEqual(early_warning.slack_alerts({"emerging": [e]}, {"emerging": []}), 1)
        self.assertEqual(d.call_args[0][0], "ew")

    def test_daily_and_weekly_reports(self):
        d = {"mode": "daily", "dates": ["2026-10-23", "2026-10-24"], "total": 10, "critical": 2, "high": 3, "kev": [], "p1": [], "pocs": 0, "top": []}
        self.assertIsNone(digest.slack_report("daily", d, {}))  # quiet day: nothing
        d["kev"] = [row("CVE-2026-1", "Acme bug")]
        body = json.dumps(digest.slack_report("daily", d, {}))
        self.assertIn("SubZer0 Daily", body)
        self.assertIn("CVE-2026-1", body)
        w = {**d, "mode": "weekly", "dates": [f"2026-10-{i}" for i in range(18, 25)], "top": [row("CVE-2026-9", "Top bug", 0)]}
        body = json.dumps(digest.slack_report("weekly", w, {}, ["PHP2Shell"], 43))
        for part in ("SubZer0 Weekly", "Week 43", "CVE-2026-9", "PHP2Shell", f"{ns.SITE_URL}week/"):
            self.assertIn(part, body)

    def test_workflows_pass_the_kv_credentials(self):
        deploy = (ROOT / ".github/workflows/deploy.yml").read_text(encoding="utf-8")
        step = deploy.split("Build the live early-warning layer", 1)[1].split("- name:", 1)[0]
        self.assertIn("CLOUDFLARE_API_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}", step)
        for wf in ("update-snapshot.yml", "digest.yml"):
            self.assertIn("CLOUDFLARE_ACCOUNT_ID", (ROOT / ".github/workflows" / wf).read_text(encoding="utf-8"))
        import deploy_bot
        self.assertIn("slack", [c for c, _ in deploy_bot.COMMANDS])


if __name__ == "__main__":
    unittest.main()
