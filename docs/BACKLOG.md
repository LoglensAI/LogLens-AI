[LogLens AI](../README.md) / [Documentation](README.md)

# Roadmap and known limits

Known gaps, so that nobody has to find them. Ideas are welcome in the [issues](https://github.com/LoglensAI/LogLens-AI/issues).

## To verify before calling it supported

- The LogLens app in a real Grafana by hand. So far its pages were clicked through with Grafana's own packages; the *Platforms* workflow opens it in a real one.
- The VS Code extension on Windows and macOS, and `loglens serve` with Grafana Cloud.
- Repeat the comparison with OpenObserve with its current version.
- An outside security audit.

## Next

- Users, roles and single sign-on for `loglens serve`.
- More than one server, and logs on object storage.
- The Grafana app in Grafana's catalog, signed. Until then Grafana has to be told to load it, and Grafana Cloud does not.
- On-call schedules, silence for planned work, and limits that adjust themselves ([ALERTS.md](ALERTS.md#what-it-cant-do)).
- Encrypting `metrics.db` and the memory of `run`. Today: file permissions and an encrypted disk.
- Single traces. Today they become metrics and errors.
- LogQL's parsers (`| json`) and calculations with values.
- `debug` for JavaScript and TypeScript that follows values as it does for Python.

## Detection

- Precision without training: on BGL most of the false alarms are FATAL lines that the operators did not care about. Only training can know that.
- Bad HDFS blocks that only stop early look like good ones. Knowing the time that passed since would find some of them.
- The quick scan (`--turbo`) knows no bursts, numbers or sessions.

## Project

- Test coverage is about 80%; the pipeline asks for 65%.
- The release pushes the version straight to `main`; with a protected branch it has to become a pull request.
