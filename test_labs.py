import unittest
from analyze import alerts, endpoint, mail, rows, Path


class Labs(unittest.TestCase):
    def setUp(self):
        self.base = [(t,"dc","alex","A","failure") for t in ("09:00:00","09:00:01","09:00:02")]

    def check_login(self, t="09:05:00", host="dc", user="alex", src="A"):
        return list(alerts(self.base+[(t,host,user,src,"success")]))

    def test_boundary(self):
        self.assertEqual(self.check_login(),[("09:05:00","dc","alex","A",3)])

    def test_expiry(self):
        self.assertFalse(self.check_login("09:05:01"))

    def test_separation(self):
        self.assertFalse(self.check_login(src="B"))
        self.assertFalse(self.check_login(host="other"))
        self.assertFalse(self.check_login(user="sam"))

    def test_mail(self):
        raw = Path("03-Phishing/message.eml").read_bytes()
        self.assertEqual(mail(raw)[0][1],"True")
        self.assertEqual(mail(raw.replace(b"billing@outside",b"billing@company"))[0][1],"False")

    def test_host(self):
        data = rows("04-Endpoint/telemetry.csv")
        self.assertEqual([r[0] for r in endpoint(data)],["WS01"])
        self.assertFalse(list(endpoint([r for r in data if r["source"]!="ids"])))

    def test_combined(self):
        data = rows("02-SIEM/soc_auth.csv")
        self.assertEqual([x[2] for x in alerts([tuple(r.values()) for r in data])],["alex","lea"])
