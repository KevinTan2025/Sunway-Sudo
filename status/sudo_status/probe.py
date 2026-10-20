"""HTTPS requests pinned to one address family, with verified TLS and fixed time budgets."""

from dataclasses import dataclass, field
import errno
import http.client
import socket
import ssl
from threading import Event, Timer
import time

from . import config

FAMILY_SOCKETS = {"v4": socket.AF_INET, "v6": socket.AF_INET6}
UNREACHABLE = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL}


@dataclass
class Reply:
    reason: str | None = None
    status: int | None = None
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    address: str | None = None
    elapsed_ms: int = 0


def resolve(host, family, port):
    for *_, sockaddr in socket.getaddrinfo(host, port, FAMILY_SOCKETS[family], socket.SOCK_STREAM):
        return sockaddr[0]
    raise LookupError(host)


class PinnedConnection(http.client.HTTPSConnection):
    """Connect to one resolved address while validating the certificate for the hostname."""

    def __init__(self, host, address, port, *, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self.address = address
        self.tls_context = context

    def connect(self):
        raw = socket.create_connection((self.address, self.port), self.timeout)
        try:
            self.sock = self.tls_context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class Requester:
    def __init__(
        self,
        *,
        context=None,
        resolver=resolve,
        port=config.ORIGIN_PORT,
        connect_timeout=config.CONNECT_TIMEOUT_SECONDS,
        total_timeout=config.REQUEST_TIMEOUT_SECONDS,
    ):
        self.context = context or ssl.create_default_context()
        if not self.context.check_hostname or self.context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("Verified TLS and hostname validation are required")
        if not 0 < connect_timeout <= total_timeout <= 30:
            raise ValueError("Invalid request time budget")
        self.resolver = resolver
        self.port = port
        self.connect_timeout = connect_timeout
        self.total_timeout = total_timeout

    def request(self, host, method, path, family, *, body_limit=0):
        if method not in ("GET", "HEAD") or family not in FAMILY_SOCKETS:
            raise ValueError("Unsupported probe request")
        started = time.monotonic()
        reply = Reply()
        try:
            reply.address = self.resolver(host, family, self.port)
        except (OSError, LookupError, UnicodeError):
            reply.reason = "dns_failed"
            reply.elapsed_ms = round((time.monotonic() - started) * 1000)
            return reply
        connection = PinnedConnection(
            host, reply.address, self.port, timeout=self.connect_timeout, context=self.context
        )
        expired = Event()

        def abort():
            expired.set()
            try:
                if connection.sock is not None:
                    connection.sock.shutdown(socket.SHUT_RDWR)
                connection.close()
            except Exception:
                pass

        timer = Timer(max(0.0, self.total_timeout - (time.monotonic() - started)), abort)
        timer.daemon = True
        timer.start()
        try:
            connection.request(
                method,
                path,
                headers={
                    "Accept": "application/json" if method == "GET" else "*/*",
                    "Accept-Encoding": "identity",
                    "User-Agent": config.USER_AGENT,
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            reply.status = response.status
            reply.headers = {key.lower(): value for key, value in response.getheaders()}
            if method == "GET":
                body = b""
                while True:
                    if expired.is_set():
                        raise TimeoutError()
                    chunk = response.read1(min(8192, body_limit + 1 - len(body)))
                    if not chunk:
                        break
                    body += chunk
                    if len(body) > body_limit:
                        reply.reason = "body_limit_exceeded"
                        body = b""
                        break
                reply.body = body
        except ssl.SSLCertVerificationError:
            reply.reason = "tls_verification_failed"
        except ssl.SSLError:
            reply.reason = "tls_failed"
        except ConnectionRefusedError:
            reply.reason = "connection_refused"
        except TimeoutError:
            reply.reason = "request_timeout"
        except OSError as error:
            reply.reason = (
                "network_unreachable" if error.errno in UNREACHABLE else "connection_failed"
            )
        except http.client.HTTPException:
            reply.reason = "protocol_failed"
        finally:
            timer.cancel()
            connection.close()
            reply.elapsed_ms = round((time.monotonic() - started) * 1000)
        if expired.is_set():
            reply.reason = "request_timeout"
        return reply
