"""OpenTelemetry's OTLP: reads what its SDKs and collectors send, as protobuf or JSON.

Only the few messages of metrics, logs and traces are needed, so this decodes them by hand and
LogLens does not depend on the protobuf package. Both forms end up as the JSON form.
"""

from __future__ import annotations

import json
import math
import re
import struct
from collections.abc import Iterator
from typing import Any

from loglens.domain.incoming import read_json

Sample = tuple[str, dict[str, str], float, float]


class OtlpError(ValueError):
    """The data is damaged, or is not OTLP."""


# message -> field number -> (name, kind, repeated). Kinds: s text, b bytes, d double, f fixed64,
# i signed fixed64, v varint, or the name of another message.
_M: dict[str, dict[int, tuple[str, str, bool]]] = {
    "metrics": {1: ("resourceMetrics", "ResourceMetrics", True)},
    "ResourceMetrics": {1: ("resource", "Resource", False), 2: ("scopeMetrics", "ScopeMetrics", True)},
    "Resource": {1: ("attributes", "KeyValue", True)},
    "ScopeMetrics": {2: ("metrics", "Metric", True)},
    "Metric": {1: ("name", "s", False), 3: ("unit", "s", False), 5: ("gauge", "Points", False),
               7: ("sum", "Points", False), 9: ("histogram", "Histogram", False), 11: ("summary", "Summary", False)},
    "Points": {1: ("dataPoints", "Number", True), 2: ("aggregationTemporality", "v", False), 3: ("isMonotonic", "v", False)},
    "Number": {7: ("attributes", "KeyValue", True), 3: ("timeUnixNano", "f", False), 4: ("asDouble", "d", False), 6: ("asInt", "i", False)},
    "Histogram": {1: ("dataPoints", "HistogramPoint", True), 2: ("aggregationTemporality", "v", False)},
    "HistogramPoint": {9: ("attributes", "KeyValue", True), 3: ("timeUnixNano", "f", False), 4: ("count", "f", False),
                       5: ("sum", "d", False), 6: ("bucketCounts", "f", True), 7: ("explicitBounds", "d", True)},
    "Summary": {1: ("dataPoints", "SummaryPoint", True)},
    "SummaryPoint": {7: ("attributes", "KeyValue", True), 3: ("timeUnixNano", "f", False), 4: ("count", "f", False),
                     5: ("sum", "d", False), 6: ("quantileValues", "Quantile", True)},
    "Quantile": {1: ("quantile", "d", False), 2: ("value", "d", False)},
    "KeyValue": {1: ("key", "s", False), 2: ("value", "Any", False)},
    "Any": {1: ("stringValue", "s", False), 2: ("boolValue", "v", False), 3: ("intValue", "v", False),
            4: ("doubleValue", "d", False), 5: ("arrayValue", "Array", False), 6: ("kvlistValue", "Pairs", False), 7: ("bytesValue", "b", False)},
    "Array": {1: ("values", "Any", True)},
    "Pairs": {1: ("values", "KeyValue", True)},
    "logs": {1: ("resourceLogs", "ResourceLogs", True)},
    "ResourceLogs": {1: ("resource", "Resource", False), 2: ("scopeLogs", "ScopeLogs", True)},
    "ScopeLogs": {2: ("logRecords", "LogRecord", True)},
    "LogRecord": {1: ("timeUnixNano", "f", False), 11: ("observedTimeUnixNano", "f", False), 2: ("severityNumber", "v", False),
                  3: ("severityText", "s", False), 5: ("body", "Any", False), 6: ("attributes", "KeyValue", True)},
    "traces": {1: ("resourceSpans", "ResourceSpans", True)},
    "ResourceSpans": {1: ("resource", "Resource", False), 2: ("scopeSpans", "ScopeSpans", True)},
    "ScopeSpans": {2: ("spans", "Span", True)},
    "Span": {1: ("traceId", "b", False), 5: ("name", "s", False), 6: ("kind", "v", False), 7: ("startTimeUnixNano", "f", False),
             8: ("endTimeUnixNano", "f", False), 9: ("attributes", "KeyValue", True), 11: ("events", "Event", True), 15: ("status", "Status", False)},
    "Event": {1: ("timeUnixNano", "f", False), 2: ("name", "s", False), 3: ("attributes", "KeyValue", True)},
    "Status": {2: ("message", "s", False), 3: ("code", "v", False)},
    # Not OTLP: what Promtail and Alloy send to Loki, and Prometheus to another server.
    "loki": {1: ("streams", "LokiStream", True)},
    "LokiStream": {1: ("labels", "s", False), 2: ("entries", "LokiEntry", True)},
    "LokiEntry": {1: ("timestamp", "Seconds", False), 2: ("line", "s", False)},
    "Seconds": {1: ("seconds", "v", False), 2: ("nanos", "v", False)},
    "remote_write": {1: ("timeseries", "Series", True)},
    "Series": {1: ("labels", "Label", True), 2: ("samples", "Sample", True)},
    "Label": {1: ("name", "s", False), 2: ("value", "s", False)},
    "Sample": {1: ("value", "d", False), 2: ("timestamp", "v", False)},
}  # fmt: skip


def _varint(data: bytes, at: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        if at >= len(data) or shift > 63:
            raise OtlpError("damaged number")
        byte = data[at]
        at += 1
        if shift == 63 and byte > 1:
            raise OtlpError("number exceeds 64 bits")
        value |= (byte & 127) << shift
        if byte < 128:
            return value, at
        shift += 7


_FIXED = {"d": "<d", "f": "<Q", "i": "<q"}


def _message(data: bytes, kind: str, depth: int = 0) -> dict[str, Any]:
    if depth > 30:
        raise OtlpError("nested too deeply")
    fields, out, at = _M[kind], {}, 0  # type: ignore[var-annotated]
    while at < len(data):
        tag, at = _varint(data, at)
        number, wire = tag >> 3, tag & 7
        if not 0 < number < (1 << 29):
            raise OtlpError("invalid field number")
        name, type_, many = fields.get(number, ("", "", False))
        value: Any
        if name:
            # Packed fixed-width fields may only represent repeated values.
            # A scalar cannot become a list based on an adversarial wire tag.
            expected = (
                {0} if type_ == "v" else ({1, 2} if many else {1}) if type_ in _FIXED else {2}
            )
            if wire not in expected:
                raise OtlpError("unexpected data")
        if wire == 0:
            value, at = _varint(data, at)
            if value >= 1 << 63:
                value -= 1 << 64
        elif wire == 1:
            if at + 8 > len(data):
                raise OtlpError("cut off")
            value = struct.unpack_from(_FIXED.get(type_, "<Q"), data, at)[0]
            at += 8
        elif wire == 2:
            size, at = _varint(data, at)
            if at + size > len(data):
                raise OtlpError("cut off")
            part = data[at : at + size]
            at += size
            if not name:
                continue
            if type_ == "s":
                value = part.decode("utf-8", "replace")
            elif type_ == "b":
                value = part.hex()
            elif type_ in _FIXED:  # packed
                if size % 8:
                    raise OtlpError("damaged list")
                out.setdefault(name, []).extend(
                    struct.unpack(f"<{size // 8}{_FIXED[type_][1]}", part)
                )
                continue
            elif type_ in _M:
                value = _message(part, type_, depth + 1)
            else:
                raise OtlpError("unexpected data")
        elif wire == 5:
            if at + 4 > len(data):
                raise OtlpError("cut off")
            at += 4
            continue
        else:
            raise OtlpError("unknown kind of field")
        if name and many:
            out.setdefault(name, []).append(value)
        elif name:
            out[name] = value
    return out


def decode(body: bytes, kind: str, content_type: str) -> dict[str, Any]:
    """``kind`` is metrics, logs, traces, loki or remote_write."""
    if "json" in content_type:
        try:
            data = read_json(body)
        except (ValueError, RecursionError):
            raise OtlpError("this is not JSON") from None
        if not isinstance(data, dict):
            raise OtlpError("this is not OTLP")
        return data
    return _message(body, kind)


def _list(value: Any) -> list[dict[str, Any]]:
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _inside(value: Any) -> list[dict[str, Any]]:
    return _list(value.get("values")) if isinstance(value, dict) else []


def _numbers(value: Any) -> list[float]:
    return [_float(x) for x in value] if isinstance(value, list) else []


def _plain(value: Any, depth: int = 0) -> Any:
    if not isinstance(value, dict) or depth > 10:
        return value
    for name in ("stringValue", "intValue", "doubleValue", "bytesValue"):
        if name in value:
            return value[name]
    if "boolValue" in value:
        return "true" if value["boolValue"] else "false"
    if "arrayValue" in value:
        return [_plain(v, depth + 1) for v in _inside(value["arrayValue"])]
    if "kvlistValue" in value:
        pairs = _inside(value["kvlistValue"])
        return {str(p.get("key")): _plain(p.get("value"), depth + 1) for p in pairs}
    return ""


def attributes(owner: Any) -> dict[str, Any]:
    pairs = _list(owner.get("attributes")) if isinstance(owner, dict) else []
    return {str(p.get("key", "")): _plain(p.get("value")) for p in pairs}


def _identity(resource: Any) -> dict[str, str]:
    a = attributes(resource)
    out = {"job": str(a.get("service.name") or "unknown")}
    instance = a.get("service.instance.id") or a.get("host.name")
    if instance:
        out["instance"] = str(instance)
    return out


_BAD = re.compile(r"[^a-zA-Z0-9_:]")
_UNITS = {"s": "seconds", "ms": "milliseconds", "us": "microseconds", "ns": "nanoseconds",
          "min": "minutes", "h": "hours", "d": "days", "By": "bytes", "KiBy": "kibibytes",
          "MiBy": "mebibytes", "GiBy": "gibibytes", "kBy": "kilobytes", "MBy": "megabytes",
          "GBy": "gigabytes", "%": "percent", "Cel": "celsius", "Hz": "hertz", "V": "volts"}  # fmt: skip


def prometheus_name(name: str, unit: str, kind: str) -> str:
    """The name OpenTelemetry's own exporter gives a metric in Prometheus."""
    out = re.sub(r"__+", "_", _BAD.sub("_", name)).strip("_") or "_"
    word = _UNITS.get(unit, "ratio" if unit == "1" and kind == "gauge" else "")
    if word and not out.removesuffix("_total").endswith(word):
        out = f"{out.removesuffix('_total')}_{word}"
    if kind == "counter" and not out.endswith("_total"):
        out += "_total"
    return "_" + out if out[0].isdigit() else out


def _labels(point: dict[str, Any], identity: dict[str, str]) -> dict[str, str]:
    out = {}
    for k, v in attributes(point).items():
        key = _BAD.sub("_", k).replace(":", "_") or "_"
        out["_" + key if key[0].isdigit() else key] = v if isinstance(v, str) else json.dumps(v)
    return {**out, **identity}


def _float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return math.nan


def _when(point: dict[str, Any], now: float) -> float:
    at = _float(point.get("timeUnixNano") or 0) / 1e9
    return at if 0 < at < 1e11 else now


class MetricsReader:
    """Turns OTLP metrics into Prometheus samples; adds up those sent as differences."""

    def __init__(self) -> None:
        self._sums: dict[tuple, float] = {}

    def _total(self, delta: bool, name: str, labels: dict[str, str], value: float) -> float:
        if not delta:
            return value
        key = (name, *sorted(labels.items()))
        if key not in self._sums and len(self._sums) > 100_000:
            self._sums.clear()
        self._sums[key] = self._sums.get(key, 0.0) + value
        return self._sums[key]

    def samples(self, data: dict[str, Any], now: float) -> Iterator[Sample]:
        for group in _list(data.get("resourceMetrics")):
            identity = _identity(group.get("resource"))
            for scope in _list(group.get("scopeMetrics")):
                for metric in _list(scope.get("metrics")):
                    yield from self._metric(metric, identity, now)

    def _metric(
        self, metric: dict[str, Any], identity: dict[str, str], now: float
    ) -> Iterator[Sample]:
        base, unit = str(metric.get("name", "")), str(metric.get("unit", ""))
        for form in ("gauge", "sum"):
            body = metric.get(form)
            if not isinstance(body, dict):
                continue
            rising = form == "sum" and bool(body.get("isMonotonic"))
            delta = form == "sum" and body.get("aggregationTemporality") in (
                1,
                "AGGREGATION_TEMPORALITY_DELTA",
            )
            name = prometheus_name(
                base, unit, "counter" if rising else "gauge" if form == "gauge" else "sum"
            )
            for p in _list(body.get("dataPoints")):
                labels = _labels(p, identity)
                value = _float(p.get("asDouble", p.get("asInt", 0)))
                yield name, labels, _when(p, now), self._total(delta, name, labels, value)
        histogram = metric.get("histogram")
        if isinstance(histogram, dict):
            name = prometheus_name(base, unit, "histogram")
            delta = histogram.get("aggregationTemporality") in (1, "AGGREGATION_TEMPORALITY_DELTA")
            for p in _list(histogram.get("dataPoints")):
                labels, when = _labels(p, identity), _when(p, now)
                bounds = [*_numbers(p.get("explicitBounds")), math.inf]
                below = 0.0
                for bound, n in zip(bounds, _numbers(p.get("bucketCounts")), strict=False):
                    below += n
                    le = "+Inf" if bound == math.inf else repr(bound).removesuffix(".0")
                    one = {**labels, "le": le}
                    yield (
                        f"{name}_bucket",
                        one,
                        when,
                        self._total(delta, f"{name}_bucket", one, below),
                    )
                yield (
                    f"{name}_sum",
                    labels,
                    when,
                    self._total(delta, f"{name}_sum", labels, _float(p.get("sum", 0))),
                )
                yield (
                    f"{name}_count",
                    labels,
                    when,
                    self._total(delta, f"{name}_count", labels, _float(p.get("count", 0))),
                )
        summary = metric.get("summary")
        if isinstance(summary, dict):
            name = prometheus_name(base, unit, "summary")
            for p in _list(summary.get("dataPoints")):
                labels, when = _labels(p, identity), _when(p, now)
                for q in _list(p.get("quantileValues")):
                    yield (
                        name,
                        {**labels, "quantile": str(_float(q.get("quantile", 0)))},
                        when,
                        _float(q.get("value", 0)),
                    )
                yield f"{name}_sum", labels, when, _float(p.get("sum", 0))
                yield f"{name}_count", labels, when, _float(p.get("count", 0))


_SEVERITY = ("INFO", "DEBUG", "DEBUG", "INFO", "WARN", "ERROR", "FATAL")


def log_records(data: dict[str, Any], now: float) -> Iterator[dict[str, Any]]:
    for group in _list(data.get("resourceLogs")):
        identity = _identity(group.get("resource"))
        for scope in _list(group.get("scopeLogs")):
            for record in _list(scope.get("logRecords")):
                number = _float(record.get("severityNumber") or 0)
                number = int(number) if 0 <= number <= 24 else 0
                body = _plain(record.get("body"))
                yield {
                    "app": identity["job"],
                    "time": _when(
                        record, _when({"timeUnixNano": record.get("observedTimeUnixNano")}, now)
                    ),
                    "level": str(
                        record.get("severityText") or _SEVERITY[min(6, (number + 3) // 4)]
                    ).upper(),
                    "message": body if isinstance(body, str) else json.dumps(body, default=str),
                    "attributes": attributes(record),
                }


def spans(data: dict[str, Any]) -> Iterator[dict[str, Any]]:
    for group in _list(data.get("resourceSpans")):
        identity = _identity(group.get("resource"))
        for scope in _list(group.get("scopeSpans")):
            for span in _list(scope.get("spans")):
                start, end = (
                    _float(span.get(k) or 0) / 1e9 for k in ("startTimeUnixNano", "endTimeUnixNano")
                )
                status = span.get("status") if isinstance(span.get("status"), dict) else {}
                yield {
                    "app": identity["job"], "identity": identity, "name": str(span.get("name", "")),
                    "server": span.get("kind") in (2, "SPAN_KIND_SERVER"), "start": start,
                    "seconds": max(0.0, end - start), "attributes": attributes(span),
                    "failed": (status or {}).get("code") in (2, "STATUS_CODE_ERROR"),
                    "exceptions": [attributes(e) for e in _list(span.get("events")) if e.get("name") == "exception"],
                }  # fmt: skip
