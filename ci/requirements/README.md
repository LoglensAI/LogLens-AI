# Exact versions for the pipelines

Every package that our pipelines and images install, with its hash, so a package that somebody
replaced later is refused. After a change in `pyproject.toml` or in a `.in` file:

```bash
bash ci/requirements/update.sh
```

The native Apple Silicon job uses `dev.txt` like the other supported platforms. The legacy Intel
macOS lock is deliberately removed: upstream cryptography removed x86-64 macOS support in 49,
and 50.0.0 is the minimum that fixes all three 2026 certificate/PKCS#7 advisories. The current
locks pin 51.0.1. Intel Mac users can use the Linux container or VM instead. Never restore `<49`
or skip hash verification to make a historical binary release build.
