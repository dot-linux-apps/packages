#!/usr/bin/env python3
"""Tests of the pure parts of update-repo.py (no network, no gpg)."""
import importlib.util
import os
import tempfile
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("update_repo", os.path.join(HERE, "update-repo.py"))
ur = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ur)

PRIMARY = "2B76741B414AAD6CD33E631213A005C0B9D7C3ED"
SUB = "568DC1F68F8FAECC797F3C7B006DAF6BB0EF334E"


def validsig(primary=PRIMARY):
    return f"[GNUPG:] VALIDSIG {SUB} 2026-11-29 1796000000 0 4 0 22 10 00 {primary}"


class Signatures(unittest.TestCase):
    def test_good(self):
        status = f"[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 006DAF6BB0EF334E ArtCraft\n{validsig()}\n"
        self.assertEqual(ur.signer_of(status), PRIMARY)

    def test_bad_wins_over_valid(self):
        status = f"[GNUPG:] BADSIG 006DAF6BB0EF334E ArtCraft\n{validsig()}\n"
        self.assertIsNone(ur.signer_of(status))

    def test_expired_or_revoked_or_missing_key(self):
        for word in ("EXPKEYSIG", "REVKEYSIG", "ERRSIG", "NO_PUBKEY"):
            self.assertIsNone(ur.signer_of(f"[GNUPG:] {word} 006DAF6BB0EF334E x\n{validsig()}"), word)

    def test_no_status(self):
        self.assertIsNone(ur.signer_of(""))

    def test_other_key(self):
        self.assertEqual(ur.signer_of(validsig("A" * 40)), "A" * 40)


class Assets(unittest.TestCase):
    def test_pick(self):
        assets = {n: "u" for n in ("photocraft-0.23.1-linux-x86_64.pkg.tar.zst",
                                   "photocraft-0.23.1-linux-x86_64.pkg.tar.zst.sig",
                                   "photocraft-0.23.1-linux-aarch64.pkg.tar.zst",
                                   "photocraft-0.23.1-linux-x86_64.deb")}
        self.assertEqual(ur.pick_assets(assets), ("photocraft-0.23.1-linux-x86_64.pkg.tar.zst",
                                                  "photocraft-0.23.1-linux-x86_64.pkg.tar.zst.sig"))

    def test_no_signature(self):
        self.assertIsNone(ur.pick_assets({"a-1.0-linux-x86_64.pkg.tar.zst": "u"}))

    def test_two_packages(self):
        names = ["a-1.0-linux-x86_64.pkg.tar.zst", "a-1.1-linux-x86_64.pkg.tar.zst"]
        self.assertIsNone(ur.pick_assets({n: "u" for n in names + [n + ".sig" for n in names]}))


class Pkginfo(unittest.TestCase):
    def test_parse_and_depends(self):
        info = ur.parse_pkginfo("# made by makepkg\npkgname = x\npkgver = 1.0-1\narch = x86_64\n"
                                "depend = glibc>=2.35\ndepend = gtk3\ndepend = so:libz.so=1-64\n")
        self.assertEqual(info["pkgname"], ["x"])
        self.assertEqual([ur.dependency_name(d) for d in info["depend"]], ["glibc", "gtk3", "so"])


class Collection(unittest.TestCase):
    METAINFO = b"""<?xml version="1.0"?><component type="desktop-application">
      <id>ai.storyteller.gridcraft</id><name>GridCraft</name><summary>Sheets</summary>
      <icon type="stock">ai.storyteller.gridcraft</icon><icon type="cached">old.png</icon></component>"""

    def test_component(self):
        c = ur.collection_component(self.METAINFO, "ai.storyteller.gridcraft", "ai.storyteller.gridcraft.png")
        self.assertEqual(c.findtext("pkgname"), "ai.storyteller.gridcraft")
        cached = c.findall("icon[@type='cached']")
        self.assertEqual(len(cached), 1)
        self.assertEqual((cached[0].text, cached[0].get("width")), ("ai.storyteller.gridcraft.png", "128"))
        self.assertEqual(c.findtext("icon[@type='stock']"), "ai.storyteller.gridcraft")

    def test_not_a_component(self):
        with self.assertRaises(ValueError):
            ur.collection_component(b"<components/>", "x", "x.png")

    def test_collection(self):
        c = ur.collection_component(self.METAINFO, "p", "p.png")
        root = ET.fromstring(ur.collection_xml([c]))
        self.assertEqual((root.tag, root.get("origin")), ("components", "dot-apps"))
        self.assertEqual(root.find("component/pkgname").text, "p")


class Sources(unittest.TestCase):
    def read(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
            f.write(text)
        problems = ur.Problems()
        try:
            return ur.read_sources(f.name, problems), problems
        finally:
            os.unlink(f.name)

    def test_repository_sources_are_valid(self):
        problems = ur.Problems()
        allowed, keys, packages = ur.read_sources(os.path.join(HERE, "..", "sources.toml"), problems)
        self.assertEqual(list(problems), [])
        self.assertEqual(len(packages), 16)
        self.assertNotIn("gtk3", allowed)

    def test_errors(self):
        (_, _, _), problems = self.read('[[key]]\nid="k"\nfile="f"\nprimary="abc"\n'
                                       '[[package]]\nname="a"\ngithub="o/a"\nkey="nope"\n'
                                       '[[package]]\nname="a"\ngithub="o/a"\nkey="k"\n')
        text = "\n".join(problems)
        self.assertIn("40-digit", text)
        self.assertIn("unknown key `nope`", text)
        self.assertIn("duplicate package `a`", text)


if __name__ == "__main__":
    unittest.main()
