# Exact versions for the pipelines

Every package that our pipelines and images install, with its hash, so a package that somebody
replaced later is refused. After a change in `pyproject.toml` or in a `.in` file:

```bash
bash ci/requirements/update.sh
```
