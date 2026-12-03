#!/bin/bash
# Builds the dot-apps repository inside an Arch Linux container (the Update workflow runs it):
#   docker run --rm -e GH_TOKEN -v "$PWD:/work" -w /work archlinux:latest bash tools/ci-update.sh
# Writes out/: the packages, their signatures, dot-apps.db/.files, dot-apps-appstream.tar.gz and
# manifest.json.
set -euo pipefail

pacman -Syu --noconfirm --needed python gnupg libarchive >/dev/null

python3 -I tools/test_update_repo.py
rm -rf out
python3 -I tools/update-repo.py --out out --downloads work/downloads
du -sh out
