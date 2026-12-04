"""Run one authenticated collection and delivery cycle. Secrets are read from stdin."""
import hashlib, hmac, json, os, sys, time, urllib.request
from urllib.parse import urlsplit

origin = os.environ["RADAR_ORIGIN"].rstrip("/")
if urlsplit(origin).scheme != "https" or urlsplit(origin).path:
    sys.exit("RADAR_ORIGIN debe ser el origen HTTPS del radar")
secret = sys.stdin.readline().strip()
if not secret:
    sys.exit("Falta la credencial de servicio")
key = hashlib.sha256(("aurabyte-job-v1:" + secret).encode()).hexdigest().encode()
stamp = str(int(time.time() * 1000))
signature = hmac.new(key, ("tick:" + stamp).encode(), hashlib.sha256).hexdigest()
request = urllib.request.Request(origin + "/api/jobs", data=b"", method="POST",
    headers={"X-Radar-Time": stamp, "X-Radar-Signature": signature})
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None
client = urllib.request.build_opener(NoRedirect())
with client.open(request, timeout=100) as res:
    result = json.load(res)
if not isinstance(result.get("sources"), list):
    sys.exit("Respuesta inesperada del radar")
print(json.dumps(result, ensure_ascii=False))
