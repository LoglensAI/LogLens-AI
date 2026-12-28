[LogLens AI](../README.md) / [Documentation](README.md)

# Roadmap and known limits

This roadmap separates current log-analysis capability from open limitations. Treat planned features as future work, not as available enterprise functionality; evaluate the [measured results](BENCHMARK.md) and [deployment requirements](ENTERPRISE.md).

Known gaps, so that nobody has to find them. Ideas are welcome in the [issues](https://github.com/LoglensAI/LogLens-AI/issues).

## To verify before calling it supported

- `loglens serve` with Grafana Cloud.
- Repeat the comparison with OpenObserve with its current version.
- An outside security audit.

## Next

- Users, roles and single sign-on for `loglens serve`.
- More than two servers that share the work, and logs on object storage.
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
