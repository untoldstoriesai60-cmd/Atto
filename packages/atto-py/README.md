# atto-verify for Python

Python client for [Atto](https://github.com/untoldstoriesai60-cmd/Atto) (a self-hosted
`atto-server` or Atto Cloud) and offline text checks that use the same pattern file as
the JS engine. Standard library only, Python 3.9+, Apache-2.0.

```bash
pip install atto-verify
```

```python
from atto import AttoClient, scan_text, wrap_untrusted

atto = AttoClient("http://localhost:8787", api_key=None)   # or ATTO_API_URL / ATTO_API_KEY
d = atto.verdict(url="https://example.com/install.sh", action="run")
if d["decision"] in ("block", "confirm"):
    raise SystemExit("; ".join(d["reasons"]))

atto.verdict(package="pypi:reqeusts", action="install")
atto.contact_lookup("+1 800 555 0100", brand="Acme Bank")
atto.merchant_check("https://shop.example/p/1", requested=[{"name": "Headphones"}], cart={"items": [...]})
atto.feed_lookup("https://blog.example/post")

# Offline: instructions aimed at agents, invisible Unicode, safe wrapping for prompts
hits = scan_text(page_text)
prompt_part = wrap_untrusted(page_text, source=url)
```

Every method returns the JSON response and raises `AttoError` (with `.status`) on errors.
Endpoints: [docs/API.md](https://github.com/untoldstoriesai60-cmd/Atto/blob/main/docs/API.md).

Tests: `python3 -m unittest discover -s tests`.
