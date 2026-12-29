"""Optional loopback-only browser UI around the existing processing engine."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import secrets
import shutil
import tempfile
import threading
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from deny_ip_toolkit import (
    SourceError,
    SourceSpec,
    normalize,
    read_source,
    redact_source,
    save_run_report,
)
from output_formats import OUTPUT_FORMATS

ASSETS = Path(__file__).with_name("web_assets")
MAX_BODY_BYTES = 50 * 1024 * 1024
MAX_TOTAL_SOURCE_BYTES = 100 * 1024 * 1024
MAX_SOURCES = 12
MAX_URL_LENGTH = 2048
MAX_METADATA_LENGTH = 300
RETENTION_SECONDS = 30 * 60
EXTENSIONS = {
    "text": "txt",
    "synology": "txt",
    "csv": "csv",
    "json": "json",
    "ipset": "ipset",
    "nftables": "nft",
}


def safe_label(value: str) -> str:
    """Labels are for display only; never use an uploaded name as a path."""
    name = value.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(char for char in name if char.isprintable()).lstrip(". ")[:100]
    return name or "uploaded file"


def metadata(value: object, field_name: str) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > MAX_METADATA_LENGTH:
        raise SourceError(f"{field_name} must be a short string")
    return value.strip() or None


def clean_report(document: dict, aliases: dict[str, str]) -> dict:
    """Replace temporary disk paths with user-facing provenance labels."""

    def replace(value: object) -> object:
        if isinstance(value, str):
            return aliases.get(value, value)
        if isinstance(value, list):
            return [replace(item) for item in value]
        if isinstance(value, dict):
            return {key: replace(item) for key, item in value.items()}
        return value

    return replace(document)


def preview_report(document: dict | None) -> dict | None:
    if document is None:
        return None
    preview = dict(document)
    for key in ("exact_duplicates", "covered_ips", "nested_ranges", "removed_entries"):
        if key in preview:
            preview[key] = preview[key][:100]
    if isinstance(preview.get("comparison"), dict):
        comparison = dict(preview["comparison"])
        for key in ("added_entries", "removed_entries"):
            comparison[key] = comparison.get(key, [])[:100]
        preview["comparison"] = comparison
    return preview


@dataclass
class Job:
    temporary: tempfile.TemporaryDirectory
    phase: str = "queued"
    message: str = "Preparing sources"
    error: str | None = None
    sources: list[SourceSpec] = field(default_factory=list)
    aliases: dict[str, str] = field(default_factory=dict)
    analysis_report: dict | None = None
    result_report: dict | None = None
    output_path: Path | None = None
    report_path: Path | None = None
    output_format: str = "text"

    @property
    def root(self) -> Path:
        return Path(self.temporary.name)

    def close(self) -> None:
        self.temporary.cleanup()


class WebServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int = 8765):
        self.state_lock = threading.RLock()
        self.job: Job | None = None
        self.csrf_token = secrets.token_urlsafe(32)
        self.expiry_timer: threading.Timer | None = None
        super().__init__(("127.0.0.1", port), WebHandler)

    def server_close(self) -> None:
        if self.expiry_timer:
            self.expiry_timer.cancel()
        with self.state_lock:
            if self.job:
                self.job.close()
                self.job = None
        super().server_close()

    def set_phase(self, job: Job, phase: str, message: str) -> None:
        with self.state_lock:
            if self.job is job:
                job.phase, job.message = phase, message

    def expire_later(self, job: Job) -> None:
        def expire() -> None:
            with self.state_lock:
                if self.job is job and job.phase not in {
                    "uploading",
                    "analyzing",
                    "processing",
                }:
                    job.close()
                    self.job = None

        with self.state_lock:
            if self.expiry_timer:
                self.expiry_timer.cancel()
            self.expiry_timer = threading.Timer(RETENTION_SECONDS, expire)
            self.expiry_timer.daemon = True
            self.expiry_timer.start()

    def run_analysis(
        self, job: Job, files: list[tuple[str, bytes]], options: dict
    ) -> None:
        try:
            self.set_phase(job, "analyzing", "Staging permitted sources")
            sources_root = job.root / "sources"
            sources_root.mkdir()
            total_bytes = 0
            for index, (filename, contents) in enumerate(files):
                suffix = ".zip" if filename.lower().endswith(".zip") else ".txt"
                target = sources_root / f"upload-{index}{suffix}"
                target.write_bytes(contents)
                total_bytes += len(contents)
                alias = safe_label(filename)
                job.aliases[str(target)] = alias
                job.sources.append(
                    SourceSpec(
                        str(target),
                        sha256=hashlib.sha256(contents).hexdigest(),
                        license=metadata(
                            options.get("upload_license"), "upload license"
                        ),
                        allowed_use=metadata(
                            options.get("upload_allowed_use"), "upload allowed use"
                        ),
                    )
                )
            for index, item in enumerate(options["urls"]):
                self.set_phase(
                    job,
                    "analyzing",
                    f"Downloading permitted source {index + 1} of {len(options['urls'])}",
                )
                location = item["url"]
                destination_dir = sources_root / f"remote-{index}"
                destination_dir.mkdir()
                downloaded = read_source(location, destination_dir, 60)
                total_bytes += downloaded.stat().st_size
                if total_bytes > MAX_TOTAL_SOURCE_BYTES:
                    raise SourceError(
                        "combined sources exceed the 100 MiB local UI limit"
                    )
                job.aliases[str(downloaded)] = redact_source(location)
                job.sources.append(
                    SourceSpec(
                        str(downloaded),
                        sha256=item.get("sha256", "").lower() or None,
                        license=metadata(item.get("license"), "license"),
                        license_url=metadata(item.get("license_url"), "license URL"),
                        allowed_use=metadata(item.get("allowed_use"), "allowed use"),
                    )
                )
            if total_bytes > MAX_TOTAL_SOURCE_BYTES:
                raise SourceError("combined sources exceed the 100 MiB local UI limit")
            self.set_phase(job, "analyzing", "Finding duplicates and overlaps")
            report_path = job.root / "analysis-report.json"
            normalize(
                job.sources,
                job.root / "analysis.txt",
                overlap_action="find",
                report_file=report_path,
            )
            report = clean_report(
                json.loads(report_path.read_text(encoding="utf-8")), job.aliases
            )
            report["output"]["path"] = "analysis.txt"
            save_run_report(report_path, report)
            with self.state_lock:
                if self.job is job:
                    job.analysis_report = report
                    job.phase = "analyzed"
                    job.message = "Analysis complete; choose an output mode"
            self.expire_later(job)
        except Exception as exc:
            self.fail_job(job, exc)

    def run_processing(self, job: Job, mode: str, output_format: str) -> None:
        try:
            self.set_phase(
                job, "processing", "Applying selected mode and export format"
            )
            output_path = job.root / f"denylist.{EXTENSIONS[output_format]}"
            report_path = job.root / "run-report.json"
            normalize(
                job.sources,
                output_path,
                overlap_action=mode,
                report_file=report_path,
                output_format=output_format,
            )
            report = clean_report(
                json.loads(report_path.read_text(encoding="utf-8")), job.aliases
            )
            report["output"]["path"] = output_path.name
            save_run_report(report_path, report)
            with self.state_lock:
                if self.job is job:
                    job.output_path = output_path
                    job.report_path = report_path
                    job.result_report = report
                    job.output_format = output_format
                    job.phase = "ready"
                    job.message = "Export and report ready for download"
            # The output and report remain for download, but input uploads do not.
            shutil.rmtree(job.root / "sources", ignore_errors=True)
            self.expire_later(job)
        except Exception as exc:
            self.fail_job(job, exc)

    def fail_job(self, job: Job, exc: Exception) -> None:
        message = str(exc) if isinstance(exc, SourceError) else "Processing failed"
        for path, alias in job.aliases.items():
            message = message.replace(path, alias)
        with self.state_lock:
            if self.job is job:
                job.phase = "failed"
                job.message = "Processing failed"
                job.error = message
        self.expire_later(job)


class WebHandler(BaseHTTPRequestHandler):
    server: WebServer

    def log_message(self, _format: str, *args: object) -> None:
        # Do not log request paths: a source URL or other private data may appear.
        return

    def send_data(
        self, code: int, data: bytes, content_type: str, filename: str | None = None
    ) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        )
        if filename:
            self.send_header(
                "Content-Disposition", f'attachment; filename="{filename}"'
            )
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, code: int, document: dict) -> None:
        self.send_data(
            code,
            json.dumps(document).encode("utf-8"),
            "application/json; charset=utf-8",
        )

    def allowed_host(self) -> bool:
        port = self.server.server_address[1]
        return self.headers.get("Host") in {f"127.0.0.1:{port}", f"localhost:{port}"}

    def authorized_post(self) -> bool:
        port = self.server.server_address[1]
        origin = self.headers.get("Origin")
        allowed_origins = {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}
        token = self.headers.get("X-CSRF-Token", "")
        return (
            self.allowed_host()
            and origin in allowed_origins
            and hmac.compare_digest(token, self.server.csrf_token)
        )

    def do_GET(self) -> None:
        if not self.allowed_host():
            self.send_json(403, {"error": "Invalid host"})
            return
        path = urlsplit(self.path).path
        if path in {"/", "/app.js", "/style.css"}:
            name = {"/": "index.html", "/app.js": "app.js", "/style.css": "style.css"}[
                path
            ]
            content_type = {
                "index.html": "text/html; charset=utf-8",
                "app.js": "text/javascript; charset=utf-8",
                "style.css": "text/css; charset=utf-8",
            }[name]
            self.send_data(200, (ASSETS / name).read_bytes(), content_type)
            return
        if path == "/api/state":
            with self.server.state_lock:
                job = self.server.job
                state = {
                    "phase": job.phase if job else "empty",
                    "message": job.message if job else "Add sources to begin",
                    "error": job.error if job else None,
                    "analysis": preview_report(job.analysis_report) if job else None,
                    "result": preview_report(job.result_report) if job else None,
                    "csrf_token": self.server.csrf_token,
                }
            self.send_json(200, state)
            return
        if path in {"/api/download/output", "/api/download/report"}:
            with self.server.state_lock:
                job = self.server.job
                if not job or job.phase != "ready":
                    self.send_json(404, {"error": "No completed export"})
                    return
                selected = (
                    job.output_path if path.endswith("output") else job.report_path
                )
                assert selected is not None
                data = selected.read_bytes()
                filename = selected.name
            self.send_data(200, data, "application/octet-stream", filename)
            return
        self.send_json(404, {"error": "Not found"})

    def read_body(self, limit: int) -> bytes:
        if self.headers.get("Transfer-Encoding"):
            raise SourceError("chunked uploads are not supported")
        raw_length = self.headers.get("Content-Length", "")
        if not raw_length.isdecimal():
            raise SourceError("Content-Length is required")
        length = int(raw_length)
        if length == 0 or length > limit:
            raise SourceError("request body exceeds the allowed size")
        body = self.rfile.read(length)
        if len(body) != length:
            raise SourceError("incomplete request body")
        return body

    def parse_upload(self) -> tuple[list[tuple[str, bytes]], dict]:
        content_type = self.headers.get("Content-Type", "")
        if not content_type.startswith("multipart/form-data;"):
            raise SourceError("expected a multipart upload")
        body = self.read_body(MAX_BODY_BYTES)
        prefix = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode(
            "utf-8"
        )
        message = BytesParser(policy=policy.default).parsebytes(prefix + body)
        if not message.is_multipart() or message.defects:
            raise SourceError("invalid multipart upload")
        files: list[tuple[str, bytes]] = []
        options = None
        for part in message.iter_parts():
            if part.defects or part.is_multipart():
                raise SourceError("invalid upload part")
            name = part.get_param("name", header="content-disposition")
            payload = part.get_payload(decode=True)
            if payload is None:
                raise SourceError("invalid upload payload")
            if name == "options" and options is None:
                try:
                    options = json.loads(payload.decode("utf-8"))
                except (UnicodeError, json.JSONDecodeError) as exc:
                    raise SourceError("invalid options JSON") from exc
            elif name == "files":
                filename = part.get_filename()
                if filename is None or not payload:
                    raise SourceError("uploaded files must not be empty")
                files.append((safe_label(filename), payload))
            else:
                raise SourceError("unexpected upload field")
        if (
            not isinstance(options, dict)
            or options.get("permission_confirmed") is not True
        ):
            raise SourceError("confirm permission to use every source")
        urls = options.get("urls", [])
        if not isinstance(urls, list) or not files and not urls:
            raise SourceError("add at least one file or URL")
        if len(files) + len(urls) > MAX_SOURCES:
            raise SourceError(f"at most {MAX_SOURCES} sources are supported")
        for item in urls:
            if not isinstance(item, dict):
                raise SourceError("each URL must have source metadata")
            location = item.get("url")
            if (
                not isinstance(location, str)
                or not location.startswith(("http://", "https://"))
                or len(location) > MAX_URL_LENGTH
            ):
                raise SourceError("source URLs must be HTTP(S) URLs")
            digest = item.get("sha256")
            if digest and (
                not isinstance(digest, str)
                or not re.fullmatch(r"[0-9a-fA-F]{64}", digest)
            ):
                raise SourceError("source SHA-256 must contain 64 hex characters")
            for field_name in ("license", "license_url", "allowed_use"):
                metadata(item.get(field_name), field_name)
        return files, options

    def do_POST(self) -> None:
        if not self.authorized_post():
            self.send_json(403, {"error": "Invalid origin or CSRF token"})
            return
        try:
            if self.path == "/api/analyze":
                with self.server.state_lock:
                    if self.server.job and self.server.job.phase in {
                        "uploading",
                        "analyzing",
                        "processing",
                    }:
                        self.send_json(409, {"error": "A job is already running"})
                        return
                files, options = self.parse_upload()
                with self.server.state_lock:
                    if self.server.job and self.server.job.phase in {
                        "uploading",
                        "analyzing",
                        "processing",
                    }:
                        self.send_json(409, {"error": "A job is already running"})
                        return
                    if self.server.job:
                        self.server.job.close()
                    job = Job(tempfile.TemporaryDirectory(prefix="deny-ip-web-"))
                    job.phase = "uploading"
                    self.server.job = job
                thread = threading.Thread(
                    target=self.server.run_analysis,
                    args=(job, files, options),
                    daemon=True,
                )
                thread.start()
                self.send_json(202, {"phase": "uploading"})
                return
            if self.path == "/api/process":
                if (
                    self.headers.get("Content-Type", "").split(";", 1)[0]
                    != "application/json"
                ):
                    raise SourceError("expected JSON options")
                try:
                    options = json.loads(self.read_body(16 * 1024).decode("utf-8"))
                except (UnicodeError, json.JSONDecodeError) as exc:
                    raise SourceError("invalid options JSON") from exc
                if not isinstance(options, dict):
                    raise SourceError("invalid processing options")
                mode = options.get("mode")
                output_format = options.get("output_format")
                if mode not in {"find", "remove_single_ips", "remove_ranges"}:
                    raise SourceError("select an explicit processing mode")
                if output_format not in OUTPUT_FORMATS:
                    raise SourceError("select a supported output format")
                if (
                    mode == "remove_ranges"
                    and options.get("acknowledge_range_loss") is not True
                ):
                    raise SourceError(
                        "confirm that removing ranges can reduce blocked coverage"
                    )
                with self.server.state_lock:
                    job = self.server.job
                    if (
                        not job
                        or job.phase not in {"analyzed", "failed"}
                        or not job.analysis_report
                    ):
                        self.send_json(409, {"error": "Run Find duplicates first"})
                        return
                    job.phase = "processing"
                    job.error = None
                thread = threading.Thread(
                    target=self.server.run_processing,
                    args=(job, mode, output_format),
                    daemon=True,
                )
                thread.start()
                self.send_json(202, {"phase": "processing"})
                return
            self.send_json(404, {"error": "Not found"})
        except SourceError as exc:
            self.send_json(400, {"error": str(exc)})


def main() -> None:
    parser = argparse.ArgumentParser(description="Local-only deny-ip-toolkit web UI")
    parser.add_argument("--port", type=int, default=8765)
    arguments = parser.parse_args()
    if not 0 <= arguments.port <= 65535:
        parser.error("port must be between 0 and 65535")
    server = WebServer(arguments.port)
    print(f"Open http://127.0.0.1:{server.server_address[1]}/ in your browser")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
