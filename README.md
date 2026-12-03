# dot-apps packages

The `dot-apps` pacman repository of the Dot Store: applications Arch does not package, taken
from their own developers. Dot does not build or change them. Each one is the developer's own
Arch package from its GitHub release, accepted only when

- its signature is good and made by the developer's key pinned in `sources.toml` (the keyring
  used holds that key alone);
- the package has the expected name and is built for x86_64;
- it depends only on what `allowed_depends` lists: libraries Dot already ships, so a store
  application brings no toolkit runtime (no GTK, Qt WebEngine, Electron, Java or Python);
- it carries AppStream metadata and a 128 x 128 icon for the store.

The signatures are checked here, in CI; the repository publishes the packages and a database
with their SHA-256, as Dot's own nightly repository does. Checking the developer's signature on
the user's machine as well needs a `dot-apps` keyring package (not made yet).

Today: the 16 Craft Apps of [ArtCraft](https://getartcraft.com/apps) (MIT OR Apache-2.0).

```
[dot-apps]
SigLevel = Optional TrustAll
Server = https://github.com/dot-linux-apps/packages/releases/download/dot-apps
```

## Layout

```
sources.toml             the packages, their GitHub repositories and signing keys
keys/                    the developers' public keys
tools/update-repo.py     downloads, checks and builds the repository
tools/test_update_repo.py
tools/ci-update.sh       what the Update workflow runs in an Arch container
```

The manual **Update** workflow builds the repository; with *publish* it replaces the
`dot-apps` release, uploading only the packages that changed. `dot-apps-appstream.tar.gz` in
that release is read by the store's catalogue ([dot-linux-apps/store](https://github.com/dot-linux-apps/store)).

Run locally on Arch (needs gpg, bsdtar and repo-add):

```sh
python3 -I tools/test_update_repo.py
python3 -I tools/update-repo.py --out out --downloads work/downloads
```

## Licence

The tools and lists here: BSD 3-Clause (`LICENSE`). The packages keep their own licences, shown
in each package and in the store.
