[LogLens AI](../README.md) / [Documentation](README.md)

# Code review

Review code changes for potential mistakes, security problems and regressions before pushing. This is developer code review, not the [public customer review system](../REVIEWS.md).

```bash
loglens review                 # everything that is not in the main branch yet, also what is not committed
loglens review --pr 42         # a pull request, without changing your files
```

It runs on your computer in a few seconds, without AI and without sending code anywhere. It answers three questions.

**1. What is wrong?** Only lines of the change are reported, not old code.

| Kind | Examples |
|---|---|
| Security holes | SQL, shell and HTML injection, `eval`, unsafe `pickle` and YAML, paths and addresses from a request, certificates that are not checked, secrets in the code, scripts of pipelines that run text from outside |
| Mistakes that assistants make | a package or function that does not exist, wrong arguments, a missing `await`, "rest of the code here", chat text in a file, code that behaves differently under test, a function the project has already |
| Tests that got weaker | assertions removed, a test that can't fail, a skipped test |
| Everyday mistakes | an error that disappears, a request without a timeout, a default list shared by all calls, a merge conflict that is still there |

`loglens review --rules` lists all of them. Most rules read Python; injection, secrets, left-out code, conflicts and
several others also work in JavaScript, TypeScript and other languages.

**2. What to read first?** Files are sorted by what can go wrong: findings, login or payment code, files that needed
many fixes before, code without a changed test.

**3. What needs no close reading?** Generated files, pure renames, moved code and changes of formatting only.

## AI-written code

`review` names a commit as AI-written when the commit says so (`Co-Authored-By: Claude`, Copilot, Cursor and others). It
does **not** guess from the style of the code: no tool can do that reliably, and a wrong accusation does harm. It looks for
the mistakes instead, whoever made them. To see which of the changed lines your tests really check, use
[`loglens prove`](AI_CODE.md).

## In a pull request

```yaml
# .github/workflows/review.yml
on: pull_request
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {fetch-depth: 0}
      - uses: actions/setup-python@v5
        with: {python-version: "3.12"}
      - run: pip install loglensai
      - run: loglens review --since "origin/$BASE" --github --fail-on high
        env:
          BASE: ${{ github.base_ref }}
```

`--github` shows the findings next to the lines. `--sarif FILE` writes them for the security page of GitHub, for GitLab
and Azure DevOps, and `--markdown FILE` writes a comment. `--fail-on high` exits 1.

`# loglens: ok` at the end of a line allows it.

## What it does not do

It finds typical mistakes, not every mistake. "Nothing found" does not mean that the change is right. It does not follow
data through the whole program as a full security scanner does. Keep a person's review for what the change is meant to do.
