"""Tests for optional max_clicks cap on links (#95)."""
import hashlib, sqlite3, tempfile, threading, time, unittest
from unittest.mock import patch
if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac("sha256", password, salt, 1, dklen)
import admin_panel, app as app_module, config, database
from routes.links import parse_max_clicks
from werkzeug.security import generate_password_hash

class ParseMaxClicksTests(unittest.TestCase):
    def test_empty_means_no_cap(self):
        self.assertEqual(parse_max_clicks(""), (None, None))
        self.assertEqual(parse_max_clicks(None), (None, None))
    def test_valid_cap(self):
        self.assertEqual(parse_max_clicks("2"), (2, None))
    def test_zero_and_text_rejected(self):
        self.assertIsNotNone(parse_max_clicks("0")[1])
        self.assertIsNotNone(parse_max_clicks("abc")[1])

class MaxClicksRedirectTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.db_path = f"{self.tmp.name}/test.db"
        for mod in (database, admin_panel, config, app_module):
            p = patch.object(mod, "DATABASE", self.db_path); p.start(); self.addCleanup(p.stop)
        self.flask_app = app_module.create_app(); self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)", ("alice", "a@example.com", "hash"))
        uid = conn.execute("SELECT id FROM users").fetchone()[0]
        self.link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, behavior_rule, created_at, max_clicks) VALUES (?, ?, ?, ?, ?, ?, datetime('now'), ?)",
            (uid, "cap2", "https://example.com", "https://example.com", "https://example.com", "standard", 2)).lastrowid
        conn.commit(); conn.close()
    def _add_visit(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO visits (link_id, session_id, ip_hash, user_agent, ts, behavior) VALUES (?, ?, ?, ?, datetime('now'), ?)",
                     (self.link_id, "s", "h", "ua", "Curious"))
        conn.commit(); conn.close()
    def test_below_cap_redirects_and_at_cap_expires(self):
        self._add_visit()
        resp = self.client.get("/r/cap2?direct=true")
        self.assertNotIn(b"click limit", resp.data)
        self._add_visit()
        resp = self.client.get("/r/cap2?direct=true")
        self.assertEqual(resp.status_code, 410)
        self.assertIn(b"click limit", resp.data)

class MaxClicksConcurrencyTests(unittest.TestCase):
    """Simultaneous visitors must never exceed max_clicks (#268)."""

    THREADS = 20

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db_path = f"{self.tmp.name}/test.db"
        for mod in (database, admin_panel, config, app_module):
            self._patch(patch.object(mod, "DATABASE", self.db_path))
        location = {"country": "US", "city": "Local", "latitude": 0.0,
                    "longitude": 0.0, "timezone": "UTC"}

        def slow_isp(ip):
            time.sleep(0.05)  # widen the gap between the check and the insert
            return {"isp": "Local", "hostname": "localhost", "org": "Local"}

        self._patch(patch("routes.links.get_client_ip", return_value="203.0.113.5"))
        self._patch(patch("routes.links.detect_region", return_value="Local"))
        self._patch(patch("routes.links.get_detailed_location", return_value=location))
        self._patch(patch("routes.links.get_isp_info", side_effect=slow_isp))
        self._patch(patch("rate_limiter.enforce_auth_rate_limit", return_value=None))
        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True

    def _patch(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def _add_link(self, code, password_hash=None):
        conn = sqlite3.connect(self.db_path)
        uid = conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (code, f"{code}@example.com", "hash")).lastrowid
        link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, "
            "behavior_rule, created_at, max_clicks, password_hash) "
            "VALUES (?, ?, ?, ?, ?, 'standard', datetime('now'), 1, ?)",
            (uid, code, "https://example.com", "https://example.com",
             "https://example.com", password_hash)).lastrowid
        conn.commit()
        conn.close()
        return link_id

    def _assert_one_winner(self, link_id, send):
        barrier = threading.Barrier(self.THREADS)
        statuses = []

        def visit():
            client = self.flask_app.test_client()
            barrier.wait(timeout=30)
            statuses.append(send(client).status_code)

        threads = [threading.Thread(target=visit) for _ in range(self.THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        conn = sqlite3.connect(self.db_path)
        visits = conn.execute(
            "SELECT COUNT(*) FROM visits WHERE link_id = ?", (link_id,)).fetchone()[0]
        conn.close()
        self.assertEqual(visits, 1)
        self.assertEqual(sorted(statuses), [302] + [410] * (self.THREADS - 1))

    def test_direct_redirect_never_exceeds_cap(self):
        link_id = self._add_link("race")
        self._assert_one_winner(link_id, lambda c: c.get("/r/race"))

    def test_password_redirect_never_exceeds_cap(self):
        link_id = self._add_link("racepw", generate_password_hash("s3cret-pass"))
        self._assert_one_winner(
            link_id, lambda c: c.post("/p/racepw", data={"password": "s3cret-pass"}))


class MaxClicksAdsInterstitialTests(unittest.TestCase):
    """Free and Elite links with max_clicks must complete the N-th click via /ads/<code> (#293)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db_path = f"{self.tmp.name}/test.db"
        for mod in (database, admin_panel, config, app_module):
            self._patch(patch.object(mod, "DATABASE", self.db_path))
        location = {"country": "US", "city": "Local", "latitude": 0.0,
                    "longitude": 0.0, "timezone": "UTC"}
        self._patch(patch("routes.links.get_client_ip", return_value="203.0.113.10"))
        self._patch(patch("routes.links.detect_region", return_value="Local"))
        self._patch(patch("routes.links.get_detailed_location", return_value=location))
        self._patch(patch("routes.links.get_isp_info", return_value={"isp": "Local", "hostname": "localhost", "org": "Local"}))
        self._patch(patch("rate_limiter.enforce_auth_rate_limit", return_value=None))
        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

    def _patch(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def _create_link(
        self,
        code,
        max_clicks=1,
        tier="free",
        password_hash=None,
        primary_url="https://example.com/dest",
        returning_url=None,
        expires_at=None,
    ):
        returning_url = returning_url or primary_url
        conn = sqlite3.connect(self.db_path)
        uid = conn.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier) VALUES (?, ?, ?, ?)",
            (f"user_{code}", f"{code}@example.com", "hash", tier),
        ).lastrowid
        link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, "
            "behavior_rule, created_at, max_clicks, password_hash, expires_at) "
            "VALUES (?, ?, ?, ?, ?, 'standard', datetime('now'), ?, ?, ?)",
            (uid, code, primary_url, returning_url, primary_url, max_clicks, password_hash, expires_at),
        ).lastrowid
        conn.commit()
        conn.close()
        return link_id

    def _visit_count(self, link_id):
        conn = sqlite3.connect(self.db_path)
        count = conn.execute(
            "SELECT COUNT(*) FROM visits WHERE link_id = ?", (link_id,)
        ).fetchone()[0]
        conn.close()
        return count

    def test_free_max_clicks_one_succeeds_through_ads_then_expires(self):
        link_id = self._create_link("free1", max_clicks=1, tier="free")

        first = self.client.get("/r/free1", follow_redirects=True)
        self.assertEqual(first.status_code, 200)
        self.assertIn(b"https://example.com/dest", first.data)
        self.assertEqual(self._visit_count(link_id), 1)

        second = self.client.get("/r/free1", follow_redirects=True)
        self.assertEqual(second.status_code, 410)
        self.assertIn(b"click limit", second.data)
        self.assertEqual(self._visit_count(link_id), 1)

    def test_free_max_clicks_two_delivers_both_clicks_before_expiring(self):
        link_id = self._create_link("free2", max_clicks=2, tier="free")

        for expected_visits in (1, 2):
            resp = self.client.get("/r/free2", follow_redirects=True)
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(self._visit_count(link_id), expected_visits)

        third = self.client.get("/r/free2", follow_redirects=True)
        self.assertEqual(third.status_code, 410)
        self.assertEqual(self._visit_count(link_id), 2)

    def test_elite_password_link_max_clicks_one_succeeds_through_ads(self):
        link_id = self._create_link(
            "elitepw",
            max_clicks=1,
            tier="elite",
            password_hash=generate_password_hash("s3cret-pass"),
        )

        first = self.client.post(
            "/p/elitepw", data={"password": "s3cret-pass"}, follow_redirects=True
        )
        self.assertEqual(first.status_code, 200)
        self.assertIn(b"https://example.com/dest", first.data)
        self.assertEqual(self._visit_count(link_id), 1)

        second = self.client.post(
            "/p/elitepw", data={"password": "s3cret-pass"}, follow_redirects=True
        )
        self.assertEqual(second.status_code, 410)
        self.assertEqual(self._visit_count(link_id), 1)

    def test_direct_ads_hit_and_invalid_tokens_stay_rejected_at_cap(self):
        from urllib.parse import parse_qs, quote, urlparse
        from itsdangerous import SignatureExpired

        self._create_link(
            "capA",
            max_clicks=1,
            tier="free",
            primary_url="https://example.com/a",
            returning_url="https://example.com/a-ret",
        )
        self._create_link("capB", max_clicks=0, tier="free", primary_url="https://example.com/b")

        r1 = self.client.get("/r/capA", follow_redirects=False)
        self.assertEqual(r1.status_code, 302)
        parsed = urlparse(r1.headers["Location"])
        token = parse_qs(parsed.query)["click_pass"][0]

        # Direct hit without token must still return 410 with zero ad impressions
        with patch.object(admin_panel, "track_ad_impression") as track_mock:
            direct = self.client.get(
                f"/ads/capA?target={quote('https://example.com/a', safe='')}"
            )
            self.assertEqual(direct.status_code, 410)
            track_mock.assert_not_called()

        # Tampered token rejected
        tampered = self.client.get(
            f"/ads/capA?target={quote('https://example.com/a', safe='')}&click_pass={token}tampered"
        )
        self.assertEqual(tampered.status_code, 410)

        # Token from link A cannot unlock link B
        cross_link = self.client.get(
            f"/ads/capB?target={quote('https://example.com/b', safe='')}&click_pass={token}"
        )
        self.assertEqual(cross_link.status_code, 410)

        # Token for primary_url cannot unlock returning_url on same link
        cross_target = self.client.get(
            f"/ads/capA?target={quote('https://example.com/a-ret', safe='')}&click_pass={token}"
        )
        self.assertEqual(cross_target.status_code, 410)

        # Expired token (>30s) rejected
        with patch("routes.links.URLSafeTimedSerializer.loads", side_effect=SignatureExpired("expired")):
            expired_tok = self.client.get(
                f"/ads/capA?target={quote('https://example.com/a', safe='')}&click_pass={token}"
            )
            self.assertEqual(expired_tok.status_code, 410)

    def test_valid_click_pass_does_not_bypass_time_expiration(self):
        from urllib.parse import quote
        from routes.links import _generate_ads_click_pass

        self._create_link(
            "timeexp",
            max_clicks=1,
            tier="free",
            primary_url="https://example.com/exp",
            expires_at="2000-01-01T00:00:00",
        )
        with self.flask_app.app_context():
            token = _generate_ads_click_pass("timeexp", "https://example.com/exp")

        resp = self.client.get(
            f"/ads/timeexp?target={quote('https://example.com/exp', safe='')}&click_pass={token}"
        )
        self.assertEqual(resp.status_code, 410)
        self.assertIn(b"expired", resp.data)


if __name__ == "__main__":
    unittest.main()