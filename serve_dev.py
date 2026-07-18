"""Run the Bloom dashboard server on a fixed port without opening a browser.

Used for local preview/testing. Normal use is the menu-bar app (`run.sh`).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bloom.server import make_server, url_for  # noqa: E402

PORT = int(os.environ.get("BLOOM_PORT", "8765"))
srv = make_server(PORT)
print("Bloom dashboard serving at", url_for(srv), flush=True)
srv.serve_forever()
