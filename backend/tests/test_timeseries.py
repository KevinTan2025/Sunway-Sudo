from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient
import pytest

from sudo_mirror import timeseries
from sudo_mirror.api import create_app
from sudo_mirror.config import Settings


NOW = 1_790_000_000.0
END = int(NOW // 60 * 60)


def matrix(values):
    rows = [[stamp, str(value)] for stamp, value in values.items()]
    result = [{"metric": {}, "values": rows}] if rows else []
    return json.dumps(
        {"status": "success", "data": {"resultType": "matrix", "result": result}}
    ).encode()


class Prometheus:
    """Answers each fixed query by name; the collected gauge is always fresh."""

    def __init__(self, values=None, failing=()):
        self.values, self.failing, self.calls = values or {}, set(failing), []

    def __call__(self, query, start, end, step, timeout):
        self.calls.append((query, start, end, step, timeout))
        name = next(key for key, text in self.queries.items() if text == query)
        if name in self.failing:
            raise OSError("refused")
        stamps = range(start, end + 1, step)
        if name == "collected":
            return matrix({stamp: stamp - 30 for stamp in stamps})
        source = self.values.get(name, 1.0)
        return matrix(source if isinstance(source, dict) else dict.fromkeys(stamps, source))

    def bind(self, interfaces, window):
        rate = f"{max(timeseries.RANGES[window][1], 300)}s"
        self.queries = {
            name: text.replace("{window}", rate)
            for name, text in timeseries.expressions(interfaces).items()
        }
        return self


def test_fixed_expressions_escape_interfaces_and_skip_unconfigured_network():
    queries = timeseries.expressions(("eth0.10", "ens18"))
    assert 'device=~"eth0\\\\.10|ens18"' in queries["network_tx"]
    assert "node_network_receive_bytes_total" in queries["network_rx"]
    assert all("{window}" in queries[name] for name in timeseries.TRAFFIC)
    assert 'mountpoint="/srv/mirror"' in queries["disk_iso"]
    assert "network_tx" not in timeseries.expressions(())


def test_ranges_stay_bounded_and_aligned():
    for window, (span, step) in timeseries.RANGES.items():
        assert span // step <= 360
        fake = Prometheus().bind(("eth0",), window)
        body = timeseries.build(window, ("eth0",), NOW, fake)
        assert body["state"] == "ok" and body["range"] == window
        assert body["end"] % step == 0 and body["end"] <= NOW
        assert body["timestamps"][0] == body["end"] - span
        assert len(body["timestamps"]) == span // step + 1
        assert all(len(values) == len(body["timestamps"]) for values in body["series"].values())
        assert set(body["series"]) == set(timeseries.SERIES)
        assert {call[3] for call in fake.calls} == {step}
        assert all(call[4] <= timeseries.TIMEOUT for call in fake.calls)


def test_missing_samples_stay_null_and_stale_traffic_is_hidden():
    stamps = list(range(END - 3600, END + 1, 60))
    fake = Prometheus(
        {
            "requests_apt": {stamp: 6 for stamp in stamps[:-5]},
            "cache_served": {stamps[0]: 100, stamps[1]: 0, stamps[2]: 50},
            "cache_upstream": {stamps[0]: 25, stamps[1]: 10, stamps[2]: 80},
            "cpu": {stamp: "NaN" for stamp in stamps},
            "memory": {stamps[0]: -0.0001, stamps[1]: 1.0002, stamps[2]: 0.5},
        }
    ).bind(("eth0",), "1h")
    body = timeseries.build("1h", ("eth0",), NOW, fake)
    series = body["series"]
    assert series["requests_apt"][:-5] == [6] * (len(stamps) - 5)
    assert series["requests_apt"][-5:] == [None] * 5
    assert series["cache_reuse"][:4] == [0.75, None, 0.0, None]
    assert set(series["cpu"]) == {None}
    assert series["memory"][:4] == [0.0, 1.0, 0.5, None]
    assert body["traffic_collected_at"] is not None

    def stalled(query, start, end, step, timeout):
        if query == fake.queries["collected"]:
            return matrix({stamp: END - 1800 for stamp in range(start, end + 1, step)})
        return fake(query, start, end, step, timeout)

    halted = timeseries.build("1h", ("eth0",), NOW, stalled)["series"]
    cutoff = stamps.index(END - 1800 + 180)
    for name in timeseries.TRAFFIC:
        assert set(halted[name][cutoff + 1 :]) == {None}
    assert halted["disk_system"][-1] == 1.0


def test_collection_freshness_is_read_now_not_at_the_last_step_boundary():
    fake = Prometheus().bind(("eth0",), "7d")
    body = timeseries.build("7d", ("eth0",), NOW, fake)
    assert NOW - body["end"] > 600
    assert body["traffic_collected_at"] == timeseries.utc(int(NOW) - 30)
    query, start, end, step, _ = fake.calls[-1]
    assert (query, start, end, step) == (timeseries.COLLECTED, int(NOW), int(NOW), 1800)


def test_failed_queries_report_partial_or_unavailable_data():
    fake = Prometheus(failing={"cpu", "collected"}).bind(("eth0",), "24h")
    body = timeseries.build("24h", ("eth0",), NOW, fake)
    assert body["state"] == "partial"
    assert set(body["unavailable"]) == {"cpu", "cache_reuse", *timeseries.TRAFFIC}
    assert body["traffic_collected_at"] is None
    assert set(body["series"]["requests_apt"]) == {None}
    assert body["series"]["memory"][0] == 1.0
    names = set(timeseries.expressions(()))
    down = timeseries.build("24h", (), NOW, Prometheus(failing=names).bind((), "24h"))
    assert down["state"] == "unavailable"
    assert {"network_tx", "network_rx"} <= set(down["unavailable"])


def test_unconfigured_interfaces_are_reported_without_querying():
    fake = Prometheus().bind((), "6h")
    body = timeseries.build("6h", (), NOW, fake)
    assert body["state"] == "ok"
    assert body["unavailable"] == ["network_rx", "network_tx"]
    assert not any("node_network" in call[0] for call in fake.calls)


@pytest.mark.parametrize(
    "payload",
    [
        b"not json",
        b"[]",
        b'{"status":"error"}',
        b'{"status":"success","data":[]}',
        b'{"status":"success","data":{"resultType":"vector","result":[]}}',
        b'{"status":"success","data":{"resultType":"matrix","result":[{},{}]}}',
        b'{"status":"success","data":{"resultType":"matrix","result":[{"values":{}}]}}',
        b'{"status":"success","data":{"resultType":"matrix","result":[{"values":[[1]]}]}}',
        b'{"status":"success","data":{"resultType":"matrix","result":[{"values":[[0,"x"]]}]}}',
    ],
)
def test_rejects_unexpected_prometheus_payloads(payload):
    with pytest.raises(ValueError):
        timeseries.parse_matrix(payload, [0, 60])


def test_non_finite_samples_and_unknown_timestamps_are_ignored():
    payload = matrix({0: "+Inf", 30: 5, 60: "2.5"})
    assert timeseries.parse_matrix(payload, [0, 60, 120]) == [None, 2.5, None]


class Handler(BaseHTTPRequestHandler):
    status, body, seen = 200, matrix({}), []

    def do_GET(self):
        Handler.seen.append(self.path)
        self.send_response(Handler.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(Handler.body)))
        self.end_headers()
        self.wfile.write(Handler.body)

    def log_message(self, *_):
        pass


@pytest.fixture
def server(monkeypatch):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(timeseries, "PORT", httpd.server_address[1])
    Handler.status, Handler.body, Handler.seen = 200, matrix({}), []
    yield Handler
    httpd.shutdown()
    httpd.server_close()


def test_http_reader_sends_only_the_fixed_query(server):
    payload = timeseries._query_range("up", 0, 60, 60, 2)
    assert json.loads(payload)["status"] == "success"
    target = urlsplit(server.seen[0])
    assert target.path == "/api/v1/query_range"
    assert parse_qs(target.query) == {
        "query": ["up"],
        "start": ["0"],
        "end": ["60"],
        "step": ["60"],
    }


def test_http_reader_rejects_errors_and_oversized_bodies(server, monkeypatch):
    server.status = 503
    with pytest.raises(OSError):
        timeseries._query_range("up", 0, 60, 60, 2)
    server.status, server.body = 200, b"x" * 2048
    monkeypatch.setattr(timeseries, "READ_LIMIT", 1024)
    with pytest.raises(ValueError):
        timeseries._query_range("up", 0, 60, 60, 2)


def test_unreachable_prometheus_is_a_bounded_unavailable_state(monkeypatch):
    with socket_closed_port() as port:
        monkeypatch.setattr(timeseries, "PORT", port)
        body = timeseries.build("1h", (), NOW)
    assert body["state"] == "unavailable"


def socket_closed_port():
    import contextlib
    import socket

    @contextlib.contextmanager
    def reserved():
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.close()
        yield port

    return reserved()


def test_live_series_shares_one_read_per_range_until_it_expires(monkeypatch):
    fake = Prometheus().bind(("eth0",), "1h")
    live = timeseries.LiveSeries(("eth0",), fetch=fake, clock=lambda: NOW)
    first = live.get("1h")
    calls = len(fake.calls)
    assert live.get("1h") is first and len(fake.calls) == calls
    clock = [0.0]
    monkeypatch.setattr(timeseries.time, "monotonic", lambda: clock[0])
    live.cache.clear()
    live.get("1h")
    clock[0] += timeseries.CACHE_SECONDS + 1
    live.get("1h")
    assert len(fake.calls) == calls * 3
    with pytest.raises(ValueError):
        live.get("2h")


def test_api_serves_live_ranges_and_rejects_mixed_selections(db_path):
    application = create_app(Settings(db_path, network_interfaces=("eth0",)))
    fake = Prometheus().bind(("eth0",), "24h")
    application.state.live_series = timeseries.LiveSeries(("eth0",), fetch=fake, clock=lambda: NOW)
    with TestClient(application) as client:
        response = client.get("/api/v1/metrics/history?period=live")
        assert response.status_code == 200
        body = response.json()
        assert body["range"] == "24h" and body["state"] == "ok"
        for value in ("9090", "query_range", "node_", "sudo_download"):
            assert value not in response.text
        for query in (
            "period=live&range=2h",
            "period=live&range=1h&year=2026",
            "period=live&month=1",
            "period=month&range=1h",
            "range=24h",
        ):
            assert client.get("/api/v1/metrics/history?" + query).status_code == 422
        assert client.get("/api/v1/metrics/history?period=month").status_code == 200
