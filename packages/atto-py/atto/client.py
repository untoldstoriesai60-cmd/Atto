"""HTTP client for an Atto API: a self-hosted atto-server, Atto Cloud, or `atto serve`.

Standard library only. Every method returns the decoded JSON response and raises
AttoError (with .status and .body) on HTTP errors.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Iterable, Optional


class AttoError(Exception):
    def __init__(self, message: str, status: int = 0, body: Optional[dict] = None):
        super().__init__(message)
        self.status = status
        self.body = body or {}


class AttoClient:
    def __init__(self, base_url: Optional[str] = None, api_key: Optional[str] = None, timeout: float = 20.0):
        self.base_url = (base_url or os.environ.get("ATTO_API_URL") or "http://localhost:8787").rstrip("/")
        self.api_key = api_key or os.environ.get("ATTO_API_KEY")
        self.timeout = timeout

    # -- transport
    def request(self, method: str, path: str, body: Any = None, query: Optional[dict] = None) -> Any:
        url = self.base_url + path
        if query:
            q = {k: str(v).lower() if isinstance(v, bool) else str(v) for k, v in query.items() if v is not None}
            if q:
                url += "?" + urllib.parse.urlencode(q)
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"content-type": "application/json", "accept": "application/json", "user-agent": "atto-py/0.1.0"}
        if self.api_key:
            headers["authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                raw = res.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            try:
                payload = json.loads(e.read() or b"{}")
            except ValueError:
                payload = {}
            raise AttoError(payload.get("error") or f"HTTP {e.code}", e.code, payload) from None
        except urllib.error.URLError as e:
            raise AttoError(f"cannot reach {self.base_url}: {e.reason}") from None

    def _post(self, path: str, body: Any) -> Any:
        return self.request("POST", path, body)

    def _get(self, path: str, **query: Any) -> Any:
        return self.request("GET", path, query=query)

    # -- Atto Verdict
    def verdict(self, url: Optional[str] = None, *, package: Optional[str] = None, content: Optional[str] = None,
                action: Optional[str] = None, receipt: bool = False, parity: Optional[bool] = None, **extra: Any) -> dict:
        """One decision before an agent reads, cites, opens, installs, runs or buys: allow / warn / confirm / block."""
        body = {k: v for k, v in dict(url=url, package=package, content=content, action=action, parity=parity, **extra).items() if v is not None}
        if receipt:
            body["receipt"] = True
        return self._post("/v1/verdict", body)

    def verdicts(self, items: Iterable[dict]) -> dict:
        return self._post("/v1/verdicts", {"items": list(items)})

    # -- Basic verdicts
    def check(self, url: str) -> dict:
        return self._post("/v1/check", {"url": url})

    def verify(self, url: str, **opts: Any) -> dict:
        return self._post("/v1/verify", {"url": url, **opts})

    def scan_content(self, content: str, url: Optional[str] = None, content_type: Optional[str] = None) -> dict:
        return self._post("/v1/verify", {"content": content, "url": url, "content_type": content_type})

    def check_package(self, spec: str) -> dict:
        return self._post("/v1/package", {"package": spec})

    def safe_fetch(self, url: str, force: bool = False, max_chars: Optional[int] = None) -> dict:
        return self._post("/v1/fetch", {"url": url, "force": force, "max_chars": max_chars})

    def filter_results(self, results: list, drop: str = "malicious") -> dict:
        return self._post("/v1/filter", {"results": results, "drop": drop})

    # -- Atto Inject Feed
    def feed_lookup(self, url: str) -> dict:
        return self._get("/v1/feed/lookup", url=url)

    def feed_list(self, since: int = 0) -> dict:
        return self._get("/v1/feed/list", since=since)

    # -- Atto Docs
    def docs_add_source(self, vendor: str, urls: list, **opts: Any) -> dict:
        return self._post("/v1/docs/sources", {"vendor": vendor, "urls": urls, **opts})

    def docs_scan(self, source_id: str) -> dict:
        return self._post(f"/v1/docs/sources/{urllib.parse.quote(source_id)}/scan", {})

    def docs_findings(self, source_id: str) -> dict:
        return self._get(f"/v1/docs/sources/{urllib.parse.quote(source_id)}/findings")

    # -- Atto Contact
    def contact_lookup(self, contact: str, brand: Optional[str] = None, kind: Optional[str] = None) -> dict:
        return self._post("/v1/contact/lookup", {"contact": contact, "brand": brand, "kind": kind})

    def contact_register_brand(self, name: str, domain: Optional[str] = None, aliases: Optional[list] = None) -> dict:
        return self._post("/v1/contact/brands", {"name": name, "domain": domain, "aliases": aliases or []})

    def contact_add_channel(self, brand_id: str, kind: str, value: str) -> dict:
        return self._post(f"/v1/contact/brands/{urllib.parse.quote(brand_id)}/channels", {"kind": kind, "value": value})

    def contact_verify_channel(self, channel_id: str, code: Optional[str] = None) -> dict:
        return self._post(f"/v1/contact/channels/{urllib.parse.quote(channel_id)}/verify", {} if code is None else {"code": code})

    # -- Atto Merchant
    def merchant_check(self, url: str, **opts: Any) -> dict:
        return self._post("/v1/merchant/check", {"url": url, **opts})

    # -- Atto Ledger
    def receipts(self, **query: Any) -> dict:
        return self._get("/v1/ledger/receipts", **query)

    def receipt(self, seq: int) -> dict:
        return self._get(f"/v1/ledger/receipts/{int(seq)}")

    def ledger_verify(self) -> dict:
        return self._get("/v1/ledger/verify")

    def keys(self) -> dict:
        return self._get("/.well-known/atto-keys.json")

    def usage(self) -> dict:
        return self._get("/v1/usage")
