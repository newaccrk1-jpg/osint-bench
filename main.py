# osint_bot.py — Discord slash-command OSINT bot
# pip install discord.py httpx dnspython
# env: DISCORD_TOKEN
# run: DISCORD_TOKEN=xxx python osint_bot.py

import os
import re
import asyncio
from typing import Any

import discord
from discord import app_commands
import httpx
import dns.asyncresolver
import dns.exception

TOKEN = os.environ["DISCORD_TOKEN"]
HTTP_TIMEOUT = 8.0
MAX_FIELD = 1024

DOMAIN_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$", re.I)
IPV4_RE   = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
EMAIL_RE  = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
USER_RE   = re.compile(r"^[a-zA-Z0-9_.-]{2,32}$")

UA = {"User-Agent": "osint-bench/1.0"}


def classify(t: str) -> str:
    t = t.strip()
    if EMAIL_RE.match(t):  return "email"
    if IPV4_RE.match(t):   return "ip"
    if DOMAIN_RE.match(t): return "domain"
    if USER_RE.match(t):   return "username"
    return "unknown"


# ---------------- collectors ----------------

async def col_dns(t: str, c: httpx.AsyncClient) -> Any:
    domain = t.split("@")[-1] if "@" in t else t
    if not DOMAIN_RE.match(domain):
        return None
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 6
    out = {}
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
        try:
            ans = await resolver.resolve(domain, rtype)
            out[rtype] = [str(r) for r in ans]
        except dns.exception.DNSException:
            out[rtype] = []
    return out


async def col_rdap(t: str, c: httpx.AsyncClient) -> Any:
    domain = t.split("@")[-1] if "@" in t else t
    if not DOMAIN_RE.match(domain):
        return None
    r = await c.get(f"https://rdap.org/domain/{domain}", headers=UA, timeout=HTTP_TIMEOUT)
    r.raise_for_status()
    j = r.json()
    ev = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", [])}
    ns = [n.get("ldhName") for n in j.get("nameservers", [])]
    ents = []
    for e in j.get("entities", []):
        v = (e.get("vcardArray") or [None, []])[1] or []
        for item in v:
            if item and item[0] == "fn":
                ents.append(item[3])
    return {"handle": j.get("handle"), "status": j.get("status"),
            "events": ev, "nameservers": ns, "entities": ents}


async def col_crtsh(t: str, c: httpx.AsyncClient) -> Any:
    domain = t.split("@")[-1] if "@" in t else t
    if not DOMAIN_RE.match(domain):
        return None
    r = await c.get(f"https://crt.sh/?q=%25.{domain}&output=json",
                    headers=UA, timeout=HTTP_TIMEOUT)
    r.raise_for_status()
    names: set[str] = set()
    for row in (r.json() or [])[:2000]:
        for n in str(row.get("name_value", "")).splitlines():
            n = n.strip().lower().removeprefix("*.")
            if n:
                names.add(n)
    return sorted(names)[:500]


async def col_certspotter(t: str, c: httpx.AsyncClient) -> Any:
    domain = t.split("@")[-1] if "@" in t else t
    if not DOMAIN_RE.match(domain):
        return None
    r = await c.get("https://api.certspotter.com/v1/issuances",
                    params={"domain": domain, "include_subdomains": "true",
                            "expand": "dns_names"},
                    headers=UA, timeout=HTTP_TIMEOUT)
    r.raise_for_status()
    names: set[str] = set()
    for x in r.json() or []:
        for n in x.get("dns_names", []):
            names.add(n)
    return sorted(names)[:500]


async def col_reverse_ip(t: str, c: httpx.AsyncClient) -> Any:
    if classify(t) != "ip":
        return None
    r = await c.get(f"https://api.hackertarget.com/reverseiplookup/?q={t}",
                    headers=UA, timeout=HTTP_TIMEOUT)
    r.raise_for_status()
    txt = r.text.strip()
    if re.search(r"error|No DNS|No A", txt, re.I):
        return []
    return [ln.strip() for ln in txt.splitlines() if ln.strip()]


async def col_ip_geo(t: str, c: httpx.AsyncClient) -> Any:
    if classify(t) != "ip":
        return None
    r = await c.get(f"https://ipapi.co/{t}/json/", headers=UA, timeout=HTTP_TIMEOUT)
    r.raise_for_status()
    j = r.json()
    if j.get("error"):
        raise ValueError(j.get("reason", "ipapi error"))
    return {"city": j.get("city"), "region": j.get("region"),
            "country": j.get("country_name"), "org": j.get("org"),
            "asn": j.get("asn"), "timezone": j.get("timezone")}


async def col_breaches(t: str, c: httpx.AsyncClient) -> Any:
    if classify(t) != "email":
        return None
    r = await c.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{t}",
                    params={"truncateResponse": "true"},
                    headers={"User-Agent": "osint-bench"}, timeout=HTTP_TIMEOUT)
    if r.status_code == 404:
        return []
    r.raise_for_status()
    return [b.get("Name") for b in r.json() or []]


async def col_social(t: str, c: httpx.AsyncClient) -> Any:
    if classify(t) != "username":
        return None
    sites = {
        "github":    f"https://api.github.com/users/{t}",
        "keybase":   f"https://keybase.io/{t}",
        "pastebin":  f"https://pastebin.com/u/{t}",
        "steam":     f"https://steamcommunity.com/id/{t}",
        "instagram": f"https://www.instagram.com/{t}/",
        "tiktok":    f"https://www.tiktok.com/@{t}",
    }
    hits: list[str] = []
    sem = asyncio.Semaphore(6)

    async def probe(name: str, url: str) -> None:
        async with sem:
            try:
                r = await c.get(url, headers=UA, timeout=HTTP_TIMEOUT,
                                follow_redirects=True)
                if r.status_code == 200:
                    hits.append(name)
            except httpx.HTTPError:
                pass

    await asyncio.gather(*(probe(n, u) for n, u in sites.items()))
    return sorted(hits)


COLLECTORS = [
    ("dns",         col_dns),
    ("whois/rdap",  col_rdap),
    ("crt.sh",      col_crtsh),
    ("certspotter", col_certspotter),
    ("reverse_ip",  col_reverse_ip),
    ("ip_geo",      col_ip_geo),
    ("breaches",    col_breaches),
    ("social",      col_social),
]


async def run_collector(name, fn, target, client) -> dict:
    try:
        data = await fn(target, client)
        if data is None:
            return {"module": name, "status": "empty", "data": None}
        empty = (isinstance(data, list) and not data) or \
                (isinstance(data, dict) and not data)
        if empty:
            return {"module": name, "status": "empty", "data": data}
        return {"module": name, "status": "ok", "data": data}
    except Exception as e:
        return {"module": name, "status": "error", "error": f"{type(e).__name__}: {e}"}


# ---------------- discord wiring ----------------

class Bot(discord.Client):
    def __init__(self):
        super().__init__(intents=discord.Intents.default())
        self.tree = app_commands.CommandTree(self)

    async def setup_hook(self):
        await self.tree.sync()

    async def on_ready(self):
        print(f"logged in as {self.user} — slash commands synced")


client = Bot()


def _truncate(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def _field_value(f: dict) -> str:
    if f["status"] == "error":
        return _truncate(f["error"], MAX_FIELD)
    if f["status"] == "empty":
        return "no data"
    return _truncate("```json\n" + __import__("json").dumps(f["data"], indent=2) + "\n```", MAX_FIELD)


@client.tree.command(name="osint", description="Run OSINT collectors against a target")
@app_commands.describe(target="domain, ip, email, or username")
async def cmd_osint(interaction: discord.Interaction, target: str):
    kind = classify(target)
    if kind == "unknown":
        await interaction.response.send_message(
            f"not a domain / ip / email / username: `{target}`", ephemeral=True)
        return

    await interaction.response.defer(thinking=True)

    async with httpx.AsyncClient(follow_redirects=True) as http:
        results = await asyncio.gather(
            *(run_collector(n, f, target, http) for n, f in COLLECTORS)
        )

    embeds = []
    summary = discord.Embed(
        title=f"OSINT — {target}",
        description=f"target kind: **{kind}**\nmodules: {len(results)}",
        color=0x39d353,
    )
    embeds.append(summary)

    for f in results:
        color = 0x39d353 if f["status"] == "ok" else (
            0xf85149 if f["status"] == "error" else 0x8b949e)
        e = discord.Embed(title=f["module"], description=_field_value(f),
                          color=color)
        embeds.append(e)
        if len(embeds) >= 10:
            break

    await interaction.followup.send(embeds=embeds)


@client.tree.command(name="osint-mod", description="Run one OSINT module")
@app_commands.describe(target="target", module="collector name")
@app_commands.choices(module=[
    app_commands.Choice(name=n, value=n) for n, _ in COLLECTORS
])
async def cmd_osint_mod(interaction: discord.Interaction,
                        target: str,
                        module: app_commands.Choice[str]):
    kind = classify(target)
    if kind == "unknown":
        await interaction.response.send_message(
            f"unrecognized target: `{target}`", ephemeral=True)
        return

    fn = dict(COLLECTORS)[module.value]
    await interaction.response.defer(thinking=True)

    async with httpx.AsyncClient(follow_redirects=True) as http:
        f = await run_collector(module.value, fn, target, http)

    color = 0x39d353 if f["status"] == "ok" else (
        0xf85149 if f["status"] == "error" else 0x8b949e)
    e = discord.Embed(title=f["module"], description=_field_value(f), color=color)
    await interaction.followup.send(embed=e)



import os
from http.server import HTTPServer, BaseHTTPRequestHandler
import threading

class Health(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

def run_health():
    port = int(os.environ.get("PORT", 10000))
    if __name__ == "__main__":
    client.run(TOKEN)
    HTTPServer(("0.0.0.0", port), Health).serve_forever()

threading.Thread(target=run_health, daemon=True).start()
