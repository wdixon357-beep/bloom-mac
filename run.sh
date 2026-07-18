#!/bin/bash
# Launch the Bloom menu-bar app.
cd "$(dirname "$0")"
if [ ! -x ".venv/bin/python" ]; then
  echo "Bloom isn't installed yet. Run ./install.sh first." >&2
  exit 1
fi
exec ./.venv/bin/python -m bloom.menubar
