#!/usr/bin/env python3
"""Builds the `dot-apps` pacman repository from the developers' own signed Arch packages.

    tools/update-repo.py --out DIR [--sources sources.toml] [--downloads DIR]

For every [[package]] of sources.toml: finds the latest release of its GitHub repository,
downloads <repo>-<version>-linux-x86_64.pkg.tar.zst and its .sig, and accepts it only when

- the signature is good and made by the pinned key of its [[key]] (gpg's VALIDSIG, primary
  fingerprint), with a keyring that holds only that key;
- the package inside has the expected name and is built for x86_64;
- it depends on nothing outside `allowed_depends` (no toolkit runtime Dot does not ship);
- it carries an AppStream metainfo file and a 128x128 PNG icon for the store.

Writes to --out: the packages (signatures checked, not republished), the repository database (dot-apps.db,
dot-apps.files, made by repo-add), dot-apps-appstream.tar.gz (an AppStream collection with the
same layout as Arch's: xml/dot-apps.xml.gz and icons/dot-apps/128x128/<package>.png, read by
the store's catalogue builder) and manifest.json (what was taken, from where, signed by whom).
Every problem is reported; the exit status is 1 when there is any, and nothing is written.

Needs gpg, bsdtar and repo-add (an Arch system); GH_TOKEN is used for the GitHub API when set.
--downloads keeps the downloaded files there between runs (a file is downloaded only once).
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
import xml.etree.ElementTree as ET

REPO = "dot-apps"
ASSET_RE = re.compile(r"^(?P<repo>[A-Za-z0-9._-]+)-(?P<version>[0-9][A-Za-z0-9._+~-]*)-linux-x86_64\.pkg\.tar\.zst$")
ICON_SIZE = "128x128"


class Problems(list):
    def add(self, where, text):
        self.append(f"{where}: {text}")


# ---------------------------------------------------------------- pure parts (tested)

def read_sources(path, problems):
    with open(path, "rb") as f:
        data = tomllib.load(f)
    keys = {}
    for key in data.get("key", []):
        if not re.fullmatch(r"[0-9A-F]{40}", key.get("primary", "")):
            problems.add(f"key {key.get('id')}", "`primary` must be a 40-digit upper-case fingerprint")
        keys[key.get("id")] = key
    packages, seen = [], set()
    for i, pkg in enumerate(data.get("package", [])):
        where = f"package {i + 1}"
        for field in ("name", "github", "key"):
            if not isinstance(pkg.get(field), str):
                problems.add(where, f"`{field}` is required")
        if pkg.get("key") not in keys:
            problems.add(where, f"unknown key `{pkg.get('key')}`")
        if pkg.get("name") in seen:
            problems.add(where, f"duplicate package `{pkg.get('name')}`")
        seen.add(pkg.get("name"))
        packages.append(pkg)
    return set(data.get("allowed_depends", [])), keys, packages


def pick_assets(assets):
    """(package asset, signature asset) of a release's assets {name: url}, or None."""
    found = [n for n in assets if ASSET_RE.match(n)]
    if len(found) != 1 or found[0] + ".sig" not in assets:
        return None
    return found[0], found[0] + ".sig"


def signer_of(status):
    """The primary fingerprint of a good signature from gpg --status-fd output, or None.
    A BADSIG, ERRSIG, EXPKEYSIG or REVKEYSIG anywhere refuses the file."""
    primary = None
    for line in status.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] != "[GNUPG:]":
            continue
        if parts[1] in ("BADSIG", "ERRSIG", "EXPKEYSIG", "REVKEYSIG", "EXPSIG", "NO_PUBKEY"):
            return None
        if parts[1] == "VALIDSIG" and len(parts) >= 12:
            primary = parts[-1].upper()
    return primary


def parse_pkginfo(text):
    info = {}
    for line in text.splitlines():
        if " = " in line and not line.startswith("#"):
            key, value = line.split(" = ", 1)
            info.setdefault(key.strip(), []).append(value.strip())
    return info


def dependency_name(dep):
    return re.split(r"[<>=:]", dep, maxsplit=1)[0]


def collection_component(metainfo_xml, package, icon_file):
    """The metainfo component with <pkgname> and a cached icon, as in Arch's collection."""
    component = ET.fromstring(metainfo_xml)
    if component.tag != "component":
        raise ValueError("the metainfo root is not <component>")
    for old in component.findall("pkgname") + component.findall("icon[@type='cached']"):
        component.remove(old)
    pkgname = ET.Element("pkgname")
    pkgname.text = package
    component.insert(1, pkgname)
    width, height = ICON_SIZE.split("x")
    icon = ET.SubElement(component, "icon", {"type": "cached", "width": width, "height": height})
    icon.text = icon_file
    return component


def collection_xml(components):
    root = ET.Element("components", {"version": "1.0", "origin": REPO})
    root.extend(components)
    ET.indent(root)
    return b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="utf-8")


# ---------------------------------------------------------------- the network and the tools

def github_release(repo):
    request = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest",
                                     headers={"Accept": "application/vnd.github+json"})
    token = os.environ.get("GH_TOKEN")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=60) as r:
        data = json.load(r)
    return data["tag_name"], {a["name"]: a["browser_download_url"] for a in data["assets"]}


def download(url, path):
    if os.path.exists(path):
        return
    tmp = path + ".part"
    with urllib.request.urlopen(url, timeout=600) as r, open(tmp, "wb") as f:
        shutil.copyfileobj(r, f, 1 << 20)
    os.replace(tmp, path)


def member(pkg, name):
    """One file of a package, or None."""
    result = subprocess.run(["bsdtar", "-xOf", pkg, name], capture_output=True)
    return result.stdout if result.returncode == 0 and result.stdout else None


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify(gnupg_homes, key, pkg, sig):
    result = subprocess.run(["gpg", "--homedir", gnupg_homes[key["id"]], "--batch", "--status-fd", "1",
                             "--verify", sig, pkg], capture_output=True, text=True)
    return result.returncode == 0 and signer_of(result.stdout) == key["primary"]


def keyrings(root, keys, work):
    homes = {}
    for kid, key in keys.items():
        home = os.path.join(work, f"gnupg-{kid}")
        os.makedirs(home, mode=0o700, exist_ok=True)
        subprocess.run(["gpg", "--homedir", home, "--batch", "--import", os.path.join(root, key["file"])],
                       check=True, capture_output=True)
        homes[kid] = home
    return homes


# ---------------------------------------------------------------- the repository

def build(root, out, downloads, sources):
    problems = Problems()
    allowed, keys, packages = read_sources(os.path.join(root, sources), problems)
    if problems:
        return problems
    work = tempfile.mkdtemp(prefix="dot-apps-")
    try:
        homes = keyrings(root, keys, work)
        taken, components, icons = [], [], {}
        for pkg in packages:
            where = pkg["name"]
            try:
                tag, assets = github_release(pkg["github"])
            except Exception as e:  # noqa: BLE001 - reported, the run goes on
                problems.add(where, f"cannot read the latest release of {pkg['github']}: {e}")
                continue
            chosen = pick_assets(assets)
            if chosen is None:
                problems.add(where, f"release {tag} of {pkg['github']} has no single linux-x86_64 .pkg.tar.zst with a .sig")
                continue
            file, sigfile = chosen
            path, sigpath = os.path.join(downloads, file), os.path.join(downloads, sigfile)
            try:
                download(assets[file], path)
                download(assets[sigfile], sigpath)
            except Exception as e:  # noqa: BLE001
                problems.add(where, f"download failed: {e}")
                continue
            key = keys[pkg["key"]]
            if not verify(homes, key, path, sigpath):
                problems.add(where, f"{file}: no good signature by {key['primary']}")
                continue
            info = parse_pkginfo((member(path, ".PKGINFO") or b"").decode("utf-8", "replace"))
            if info.get("pkgname") != [pkg["name"]]:
                problems.add(where, f"{file} is the package {info.get('pkgname')}, not {pkg['name']}")
                continue
            if info.get("arch") != ["x86_64"]:
                problems.add(where, f"{file} is built for {info.get('arch')}")
                continue
            extra = sorted({dependency_name(d) for d in info.get("depend", [])} - allowed)
            if extra:
                problems.add(where, f"depends on {', '.join(extra)}, outside allowed_depends")
                continue
            app_id = pkg["name"]
            metainfo = member(path, f"usr/share/metainfo/{app_id}.metainfo.xml")
            icon = member(path, f"usr/share/icons/hicolor/{ICON_SIZE}/apps/{app_id}.png")
            if metainfo is None or icon is None:
                problems.add(where, f"{file} lacks its metainfo or its {ICON_SIZE} icon")
                continue
            try:
                components.append(collection_component(metainfo, app_id, f"{app_id}.png"))
            except (ET.ParseError, ValueError) as e:
                problems.add(where, f"metainfo: {e}")
                continue
            icons[f"{app_id}.png"] = icon
            taken.append({"name": app_id, "version": info["pkgver"][0], "file": file,
                          "sha256": sha256(path), "source": assets[file], "release": tag,
                          "signed_by": key["primary"], "depends": info.get("depend", [])})
        if problems:
            return problems

        os.makedirs(out, exist_ok=True)
        # Only the packages: the developer's signatures were checked above, and a .sig next to a
        # package would make repo-add embed it, so pacman on Dot would ask for a key its keyring
        # does not hold. Until a dot-apps keyring package exists, pacman checks the database's
        # SHA-256 (as for Dot's nightly repository).
        for entry in taken:
            shutil.copyfile(os.path.join(downloads, entry["file"]), os.path.join(out, entry["file"]))
        subprocess.run(["repo-add", "--quiet", os.path.join(out, f"{REPO}.db.tar.gz")]
                       + [os.path.join(out, e["file"]) for e in taken], check=True)
        # GitHub release assets cannot be symlinks: the plain names are copies.
        for kind in ("db", "files"):
            link = os.path.join(out, f"{REPO}.{kind}")
            os.remove(link)
            shutil.copyfile(os.path.join(out, f"{REPO}.{kind}.tar.gz"), link)
        with tarfile.open(os.path.join(out, f"{REPO}-appstream.tar.gz"), "w:gz") as tar:
            def add(name, data):
                ti = tarfile.TarInfo(name)
                ti.size, ti.mode = len(data), 0o644
                tar.addfile(ti, io.BytesIO(data))
            add(f"xml/{REPO}.xml.gz", gzip.compress(collection_xml(components), mtime=0))
            for name, data in sorted(icons.items()):
                add(f"icons/{REPO}/{ICON_SIZE}/{name}", data)
        with open(os.path.join(out, "manifest.json"), "w", encoding="utf-8") as f:
            json.dump({"repository": REPO, "packages": taken}, f, indent=1)
            f.write("\n")
        return problems
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True)
    parser.add_argument("--sources", default="sources.toml")
    parser.add_argument("--downloads", default=None)
    parser.add_argument("--root", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    args = parser.parse_args()
    downloads = args.downloads or tempfile.mkdtemp(prefix="dot-apps-dl-")
    os.makedirs(downloads, exist_ok=True)
    problems = build(args.root, args.out, downloads, args.sources)
    if problems:
        for p in problems:
            print(p, file=sys.stderr)
        print(f"{len(problems)} problem(s); no repository written", file=sys.stderr)
        return 1
    with open(os.path.join(args.out, "manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    for p in manifest["packages"]:
        print(f"{p['name']} {p['version']}")
    print(f"{len(manifest['packages'])} packages in {REPO}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
