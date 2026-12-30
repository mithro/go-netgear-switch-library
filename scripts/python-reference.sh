#!/bin/sh
# Install the reference Python library for the cross-language tests, at the
# commit in test/crosslang/PYTHON_COMMIT or the ref given as $1. Python 3.12:
# the library's telnet transport needs telnetlib, which 3.13 removed.
set -eu
cd "$(dirname "$0")/.."
ref=${1:-$(cat test/crosslang/PYTHON_COMMIT)}
dir=tmp/python-reference
url=https://github.com/mithro/python-netgear-switch-library
if [ ! -d "$dir/.git" ]; then
    git init -q "$dir"
fi
git -C "$dir" fetch -q --depth 1 "$url" "$ref"
git -C "$dir" checkout -q --detach FETCH_HEAD
cd "$dir"
uv sync -q --frozen --python 3.12 --extra async --extra http --extra ssh --extra mcp
echo "Python library at $(git rev-parse --short HEAD) in $dir"
