# Releasing LogLens AI

The goal: the git tag, the version in `src/loglens/_version.py`, the PyPI
release, and the GitHub Release assets all agree, so the one-line installers and
`pip install loglensai` always work.

## Distribution metadata checklist

- Review the PyPI long description in `README.md`, summary, search keywords and project URLs in `pyproject.toml`.
- Review the Docker Hub overview in `docs/DOCKER.md` and the matching short description in `.github/workflows/docker-publish.yml` and `Dockerfile`. The short description is at most 100 characters.
- Verify build metadata and test install commands before creating the release. Check the package description and image overview after publication.
- Do not advertise unreleased premium features, unsupported benchmark claims or a new version before publication. Published PyPI artifacts are immutable; documentation metadata is updated through the next legitimate release.
- GitHub repository description, topics and website are managed separately in repository settings.

## Protection

Others change `main` only through pull requests with passing checks and the approval of the owner in `.github/CODEOWNERS`, and
only the release makes `v*` tags. Administrators may push to `main` and merge without an approval; **CI** then runs after the
push, and the release does not start on a commit where it is not green. Nobody can delete `main` or change its history.
`python scripts/protect_repo.py rules` sets this; the names of the required checks are in that file, so change them there when
a job in `ci.yml` gets a new name.

The release pushes with a key of its own, `RELEASE_KEY`, in the environment `release`, which only runs on `main` can read.
`python scripts/protect_repo.py key` makes it, and makes a new one when you run it again. Nothing is tagged or published
before the person who ran it has approved the release: **Actions > the run > Review deployments > release > Approve**.

No password for PyPI is stored. PyPI trusts two workflows by name, `release.yml` and `publish-pypi.yml`, together with the
environment `pypi`, which only runs on `main` can enter. Both are listed under
[Publishing](https://pypi.org/manage/project/loglensai/settings/publishing/). **A new name for one of these files, the environment
or the repository has to be entered there too.** `python scripts/protect_repo.py pypi` makes the environment.

When you change `CLA.md`, run `python scripts/protect_repo.py cla`. Everybody then signs the new text with their next pull request.

## Single source of truth

The version lives in `src/loglens/_version.py`. `pyproject.toml` reads it
dynamically, and the CI **consistency** job asserts
`hatch version == loglens.__version__ == loglens version (CLI)`. Never hand-edit
the version anywhere else; the release workflow bumps it.

## Cutting a release (one button)

1. Make sure the commit you want to ship is on `main` and its **CI** run is green.
2. Go to **Actions > Release > Run workflow**, pick `main`, choose the bump
   (`patch` / `minor` / `major`) and run it.

That one run (`.github/workflows/release.yml`) does everything, in order. Each
step only starts if the previous one succeeded:

| Job | What it does | Guards |
|---|---|---|
| `prepare` | Bumps `_version.py`, regenerates `CHANGELOG.md`, commits, tags `vX.Y.Z`, pushes with `RELEASE_KEY`, creates a **draft** GitHub Release. The tag also starts **Publish Docker image** | Must run on `main`; CI must be green on the commit (override: `skip_ci_check`); the new tag must not exist; the version must not already be on PyPI |
| `binaries` | Calls `release-binaries.yml`: builds Linux / macOS arm64 / Windows (zip + MSI) / .deb, smoke-tests each binary (Windows also through `install.ps1`), attaches them and `install.sh` / `install.ps1` to the draft | Any failed build stops the release before PyPI |
| `pypi-files` | Calls `publish-pypi.yml` for the same tag: builds, checks and signs the wheel and the source archive | Nothing is uploaded yet |
| `pypi` | Uploads them | PyPI only accepts this workflow in the environment `pypi`; skips files already uploaded |
| `publish` | Takes the release out of draft and marks it latest | Only after binaries and PyPI succeeded, so `/releases/latest` never points at a release without assets |
| `publish-apt-r2` | Optionally publishes the existing signed APT repository to R2 after the GitHub release is public | Opt-in: `R2_APT_AUTO_PUBLISH=true`; independent of the public release gate |
| `verify` | Runs `scripts/verify_release.sh X.Y.Z --pypi --installers` | Fails unless tag == `_version.py` == PyPI latest == every asset present and downloadable via `/releases/latest/download/` |

Expected assets on every release:

- `loglens-linux-x86_64.tar.gz`
- `loglens-macos-arm64.tar.gz`
- `loglens-windows-x86_64.zip` and `loglens-windows-x86_64.msi`
- `loglens_<version>_amd64.deb`
- `install.sh`, `install.ps1`

> **Why one workflow?** A release created by a workflow with the default
> `GITHUB_TOKEN` does not trigger other workflows, so the old flow (create the
> release, then hope `release-binaries` fires on the `release` event) left
> releases with no binaries. `release.yml` now calls the build and PyPI
> workflows directly.

## Checking any release by hand

```bash
GH_TOKEN=... scripts/verify_release.sh 0.13.2 --pypi --installers
```

It prints `OK` / `MISSING` per item and exits non-zero if anything is missing.
`release-binaries.yml` also runs it (without the PyPI check) at the end of every
`release`-event or manual run.

## Other ways builds run

- **Publishing a release from the GitHub UI** still fires `release-binaries` on
  the `release` event and attaches everything. PyPI is then a separate manual
  run of **Publish to PyPI**.
- **Manual "Run workflow" on `release-binaries`** builds for the version in
  `_version.py` (or the `version` input), creates the release if needed and
  uploads the assets, then verifies them.

## Recovery

- **A job after `prepare` failed** (build, PyPI, publish): keep the tag and
  draft. Fix the workflow or packaging cause on `main` and wait for green CI. Then run
  **Actions > Release > Run workflow**, select `main` and set
  `resume_tag` to the existing draft version (e.g. `v1.0.0`). Leave
  `skip_ci_check` unchecked. The bump option is ignored when resuming;
  this rebuilds the existing tag rather than creating or rewriting a tag. The
  draft must exist, and its source version must match the tag. The original
  failed run uses its original workflow revision, so re-running it would not
  pick up workflow fixes. After publication, a verify failure should be
  investigated with `scripts/verify_release.sh` rather than resuming a public release.
- **An existing release is missing assets** (e.g. the verify step or the
  script reports `MISSING`): run **Actions > release-binaries > Run workflow**
  from `main` with `ref` set to the release tag (e.g. `v0.13.1`). It builds that
  tag's code (version taken from its `_version.py`), uploads to the existing
  release and then verifies it. Leave `ref` blank only if you mean to build the
  current branch.
- **To delete a tag**, as in the next two points, first run `python scripts/protect_repo.py off`, and `... rules` afterwards.
- **Tag/version mismatch:** fix `_version.py`, delete the bad tag
  (`git tag -d vX && git push origin :refs/tags/vX`) and its release, then cut
  the release again.
- **PyPI ahead of GitHub (or vice versa):** PyPI versions are immutable, so bump
  to the next patch rather than trying to overwrite one.
- **Abandon a release before `publish`:** delete the draft release and the tag
  (`git push origin :refs/tags/vX.Y.Z`) and revert the `chore(release)` commit.

## Package managers

After a release is out, one script publishes it to Homebrew, Scoop and winget, with your own GitHub login (`gh auth login`):

```bash
python scripts/publish_packages.py homebrew scoop winget 1.0.0 --dry-run    # look at the files in dist-packages/
python scripts/publish_packages.py homebrew scoop winget 1.0.0
```

It makes the public repositories `LoglensAI/homebrew-tap` and `LoglensAI/scoop-bucket` if they are not there, writes the files with the checksums of
the release, and opens a pull request at `microsoft/winget-pkgs`. Running it twice does no harm. Microsoft's people look at the first pull request
for a few days, and their bot asks you once to accept an agreement.

To let the release pipeline do Homebrew and Scoop by itself, add the secret `TAP_TOKEN`: a fine-grained token that may write the contents of these
two repositories. winget needs the script for every version.

**Check each one on a real computer before you name it in the documentation.** A command that fails costs more users than a missing one. Then add
its row to `INSTALL.md` and `README.md`:

| Platform | Row |
|---|---|
| macOS, Linux | `brew install loglensai/tap/loglens` |
| Windows | `winget install LoglensAI.LogLens` |
| Windows | `scoop bucket add loglens https://github.com/LoglensAI/scoop-bucket`, then `scoop install loglens` |

APT distribution uses a separate signed repository on Cloudflare R2; see
[APT repository setup and recovery](docs/APT_R2.md). Cloudsmith publication
has been removed from both native and full release workflows. Existing GitHub
Release .deb assets remain available. DNF and YUM are not advertised because
the pipeline builds no `.rpm` yet.
