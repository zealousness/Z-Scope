import gzip
from contextlib import ExitStack
import http.server
import json
from pathlib import Path
import shutil
import tempfile
from urllib.parse import parse_qs, unquote, urlparse

from .._version import __version__
from .dashboard_server import DashboardHttpServer
from . import services as web_services
from .review_reports import MAX_IMPORT_BYTES, ReportReviewService
from .acceptance_service import AcceptanceReviewService
from .scan_jobs_service import ScanJobsHttpService
from .semantics_service import SemanticsService
from ..orchestration.scan_request import ScanRequestError, ScanRequestService

PORT = 8000
WEB_DIR = Path(__file__).parent / "static"
REPORT_FILENAME = "zscope_batch_report.json"
NATIVE_DOWNLOAD_BYTES = 64 * 1024 * 1024
CONFIG_FILENAME = "zscope.yaml"
USER_CONFIG_WORKBOOK_NAME = "user_config.xlsx"

_config_service = web_services.ConfigService()
_rule_service = web_services.RuleService()
_wiki_control_service = web_services.WikiControlService()
_workbook_service = web_services.WorkbookService()
_user_config_service = web_services.UserConfigService()
_cpg_service = web_services.CpgService()
_source_snippet_service = web_services.SourceSnippetService()
_report_feedback_service = web_services.ReportFeedbackService()
_scan_request_service = None
_acceptance_review_service = None
_scan_jobs_http_service = None
_project_library = None
_semantics_service = SemanticsService(Path(CONFIG_FILENAME))


def persist_validation_feedback(updates):
    return _report_feedback_service.persist_validation_feedback(updates)


class ZScopeHandler(http.server.SimpleHTTPRequestHandler):
    @property
    def project_library(self):
        return getattr(self.__dict__.get("server"), "project_library", _project_library)

    def __getattr__(self, name):
        if name in {
            "_config_service", "_rule_service", "_wiki_control_service", "_workbook_service",
            "_user_config_service", "_cpg_service", "_source_snippet_service",
            "_report_feedback_service", "_scan_request_service", "_acceptance_review_service",
            "_scan_jobs_http_service",
            "_semantics_service",
        }:
            context = self.__dict__.get("_project_context")
            return getattr(context, name) if context is not None else globals()[name]
        raise AttributeError(name)

    def _bind_project(self):
        self._project_context = None
        if self.project_library is None:
            return True
        parsed = urlparse(self.path)
        if not parsed.path.startswith("/api/") or parsed.path == "/api/version" or parsed.path.startswith("/api/projects"):
            return True
        identity = self.headers.get("X-ZScope-Project", "")
        if parsed.path in {"/api/user_config/workbook/download", "/api/offline_report"}:
            identity = identity or (parse_qs(parsed.query).get("project") or [""])[0]
        if not identity:
            self._send_json({"code": "project_required", "error": "请先选择工程 YAML"}, status=409)
            return False
        try:
            self._project_context = self.project_library.context(identity)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            self._send_json({"code": "project_unavailable", "error": str(exc)}, status=409)
            return False
        return True

    def _same_origin_write(self):
        if self.project_library is None:
            return True
        origin = self.headers.get("Origin")
        if origin and (urlparse(origin).scheme != "http" or urlparse(origin).netloc != self.headers.get("Host")):
            self._send_json({"error": "跨站项目操作被拒绝", "code": "invalid_origin"}, status=403)
            return False
        return True

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(WEB_DIR), **kwargs)

    def _send_json(self, payload, status=200):
        from ..reporting.json_stream import iter_json

        # Finish encoding before sending headers so a bad lazy node cannot
        # turn a failed response into a partial HTTP 200. Compress as we go.
        encodings = getattr(self, "headers", {}).get("Accept-Encoding", "")
        accepts_gzip = "gzip" in {part.strip().lower() for part in encodings.split(",")}
        encoder = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"))
        with tempfile.SpooledTemporaryFile(max_size=2 * 1024 * 1024) as body:
            buffer = bytearray()
            large = False
            with ExitStack() as stack:
                output = body
                for part in iter_json(encoder, payload, transient=True):
                    buffer.extend(part.encode())
                    if len(buffer) < 64 * 1024:
                        continue
                    if not large and accepts_gzip:
                        output = stack.enter_context(
                            gzip.GzipFile(fileobj=body, mode="wb", compresslevel=1)
                        )
                    large = True
                    output.write(buffer)
                    buffer.clear()
                output.write(buffer)
            self.send_response(status)
            self.send_header("Content-type", "application/json")
            if large:
                self.send_header("Vary", "Accept-Encoding")
                if accepts_gzip:
                    self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(body.tell()))
            self.end_headers()
            body.seek(0)
            try:
                shutil.copyfileobj(body, self.wfile, length=256 * 1024)
            except (BrokenPipeError, ConnectionResetError):
                return

    def end_headers(self):
        # Version-locked vendor bundles can be cached by the browser; keep API
        # responses and first-party dashboard scripts non-cached so edits apply immediately.
        path = urlparse(getattr(self, "path", "") or "").path
        if getattr(self, "command", "") in ("GET", "HEAD") and path.startswith("/vendor/"):
            self.send_header("Cache-Control", "public, max-age=86400")
        else:
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            self.send_header("Pragma", "no-cache")
            self.send_header("Expires", "0")
        super().end_headers()

    def _knowledge_route(self, method):
        parts = urlparse(self.path).path.split("/")
        if (len(parts) < 4 or parts[1] != "api" or parts[2] not in {"wiki", "review_memory"}
                or (parts[2] == "wiki" and parts[3] in {"query", "status"})):
            return False
        context = self.__dict__.get("_project_context")
        if context is None:
            self._send_json({"error": "请先选择工程 YAML", "code": "project_required"}, status=409)
            return True
        section = parts[2]
        route = [unquote(part) for part in parts[3:]]
        service = getattr(context, section)
        try:
            payload = {}
            if method != "GET":
                size = int(self.headers.get("Content-Length", 0))
                limit = (4 * ((context.wiki.wiki.max_total_bytes + 2) // 3) + 1024 * 1024
                         if section == "wiki" and route == ["imports", "upload"] else 1024 * 1024)
                if not 0 <= size <= limit:
                    self.close_connection = True
                    self._send_json({"error": "请求超过大小限制"}, status=413)
                    return True
                if size:
                    if self.headers.get_content_type() != "application/json":
                        raise ValueError("请使用 application/json")
                    payload = json.loads(self.rfile.read(size))
                if not isinstance(payload, dict):
                    raise ValueError("请求必须是 JSON 对象")
            if method == "POST" and route == ["enable"]:
                result = self.project_library.enable_knowledge(self.headers["X-ZScope-Project"], section)
            else:
                result = service.handle(method, route, payload)
            self._send_json(result, status=202 if method == "POST" and route == ["rebuild"] else 200)
        except KeyError:
            self._send_json({"error": "当前工程中找不到该资源"}, status=404)
        except TimeoutError:
            self._send_json({"error": "当前工程正在写入，请稍后再试"}, status=409)
        except (ValueError, TypeError) as exc:
            self._send_json({"error": str(exc)[:500]}, status=400)
        except Exception:
            self._send_json({"error": "当前工程操作失败，请检查配置或状态目录"}, status=500)
        return True

    def do_PATCH(self):
        if self._same_origin_write() and self._bind_project() and not self._knowledge_route("PATCH"):
            self.send_error(404)

    def do_PUT(self):
        if self._same_origin_write() and self._bind_project() and not self._knowledge_route("PUT"):
            self.send_error(404)

    def _assistant_confirmation(self, token, payload=None):
        inbox = getattr(self.server, "review_inbox", None)
        if inbox is None or not isinstance(token, str):
            self._send_json({"error": "请使用发起本次确认的副驾驶服务。"}, status=404)
            return
        try:
            service = self._semantics_service
            if payload is None:
                result = inbox.status(service.config_path, token)
            else:
                if set(payload) != {"review_id", "selected"}:
                    raise ValueError("请只提交本次确认的勾选项。")
                result = inbox.decide(service, token, payload["selected"])
            self._send_json(result, status=409 if result["state"] == "failed" else 200)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, status=409)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/projects":
            try:
                self._send_json(self.project_library.list() if self.project_library else {"enabled": False})
            except (OSError, ValueError) as exc:
                self._send_json({"error": str(exc)}, status=400)
            return
        if parsed.path == "/api/projects/browse" and self.project_library:
            try:
                self._send_json(self.project_library.browse((parse_qs(parsed.query).get("path") or [""])[0]))
            except (OSError, ValueError) as exc:
                self._send_json({"error": str(exc)}, status=400)
            return
        if not self._bind_project():
            return
        if self._knowledge_route("GET"):
            return
        if parsed.path == "/api/semantics/confirmation":
            self._assistant_confirmation((parse_qs(parsed.query).get("review_id") or [""])[0])
            return
        if parsed.path == "/api/semantics" or parsed.path.startswith("/api/semantics/"):
            status, response = self._semantics_service.get(parsed.path, parsed.query)
            self._send_json(response, status=status)
            return
        if self._legacy_semantics_blocked(parsed.path):
            return
        if parsed.path == "/api/report_progress":
            jobs = self._scan_jobs_http_service
            query = parse_qs(parsed.query)
            export_id = (query.get("export_id") or [""])[0]
            import_id = (query.get("import_id") or [""])[0]
            self._send_json(
                {
                    "current": self._report_feedback_service.index_progress.current,
                    "export": self._report_feedback_service.export_progress.get(export_id),
                    **(
                        {"import": self._report_feedback_service.import_progress.get(import_id)}
                        if import_id
                        else {}
                    ),
                    "snapshot": jobs.index_progress() if jobs else None,
                    "semantics": self._semantics_service.progress.current,
                }
            )
        elif parsed.path == "/api/findings":
            params = parse_qs(parsed.query, keep_blank_values=True)
            if "job_id" in params:
                if len(params["job_id"]) != 1:
                    self._send_json({"error": "作业身份无效"}, status=400)
                    return
                if self._scan_jobs_http_service is None:
                    self._send_json({"error": "持久作业服务不可用"}, status=503)
                    return
                status, response = self._scan_jobs_http_service.findings(
                    params["job_id"][0],
                    view=web_services.selected_report_view(self.path),
                    projection="queue" if params.get("projection") == ["queue"] else "",
                )
                self._send_json(response, status=status)
            else:
                try:
                    self._send_json(self._report_feedback_service.selected_view_payload(self.path))
                except (OSError, ValueError, RuntimeError, TypeError, AttributeError) as exc:
                    self._send_json(
                        {
                            "error": "报告读取失败，请确认文件完整后刷新。",
                            "code": "report_unavailable",
                            "report_available": False,
                            "report_status": "unreadable" if isinstance(exc, (OSError, RuntimeError)) else "invalid",
                        },
                        status=503,
                    )
        elif parsed.path in {"/api/jobs", "/api/schedules"} or parsed.path.startswith(("/api/jobs/", "/api/schedules/")):
            if self._scan_jobs_http_service is None:
                self._send_json({"error": "持久作业服务不可用", "code": "unavailable"}, status=503)
                return
            status, response = self._scan_jobs_http_service.get(parsed.path, parsed.query)
            self._send_json(response, status=status)
        elif parsed.path == "/api/acceptance/dispositions":
            if self._acceptance_review_service is None:
                self._send_json({"error": "项目处置服务不可用", "code": "unavailable"}, status=503)
                return
            status, response = self._acceptance_review_service.get(parsed.query)
            self._send_json(response, status=status)
        elif parsed.path in {"/api/issue_report", "/api/offline_report"}:
            service = ReportReviewService(self._report_feedback_service, self._source_snippet_service)
            try:
                if parsed.path == "/api/issue_report":
                    params = parse_qs(parsed.query, keep_blank_values=True)
                    key = (params.get("issue_id") or [""])[0]
                    fields = {}
                    if "job_id" in params:
                        if len(params["job_id"]) != 1:
                            raise ValueError("作业身份无效")
                        if self._scan_jobs_http_service is None:
                            self._send_json({"error": "持久作业服务不可用"}, status=503)
                            return
                        from .review_reports import live_detail_keys

                        status, data = self._scan_jobs_http_service.findings(
                            params["job_id"][0],
                            view="with_needs_review",
                            full_report=True,
                            projection="detail",
                            detail_keys=live_detail_keys(
                                key, (params.get("build_context_id") or [None])[0]
                            ),
                        )
                        if status != 200:
                            self._send_json(data, status=status)
                            return
                        service = ReportReviewService(
                            self._report_feedback_service, self._source_snippet_service,
                            bound=(data["report"], data["review_scope"]["filename"]),
                        )
                        fields = {key: data[key] for key in ("partial", "validation_progress")}
                    detail = service.issue_report(
                        key,
                        build_context_id=(params.get("build_context_id") or [None])[0],
                        view=(params.get("view") or [None])[0],
                        with_details=params.get("details") == ["1"],
                    )
                    self._send_json({**detail, **fields})
                else:
                    self._send_offline_report(
                        service, parse_qs(parsed.query, keep_blank_values=True)
                    )
            except KeyError as exc:
                self._send_json({"error": str(exc)}, status=404)
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=400)
            except (BrokenPipeError, ConnectionResetError):
                return
            except OSError as exc:
                self._send_json({"error": f"报告读取或导出失败：{exc}"}, status=500)
        elif parsed.path == "/api/version":
            self._send_json({"version": __version__, "display": f"v{__version__}"})
        elif parsed.path == "/api/config/structured":
            try:
                self._send_json(self._config_service.structured_payload())
            except Exception as exc:
                self._send_json({"error": str(exc), "config": {}}, status=400)
        elif parsed.path == "/api/config":
            try:
                self._send_json(self._config_service.read_text())
            except OSError as exc:
                self._send_json({"content": "", "error": str(exc)}, status=500)
        elif parsed.path == "/api/scan/prepare":
            try:
                self._send_json(self._config_service.prepare_project())
            except (OSError, ValueError, TypeError) as exc:
                self._send_json({"error": str(exc)}, status=400)
        elif parsed.path == "/api/scan/status":
            if self._scan_request_service is None:
                self._send_json({"error": "scan service is unavailable"}, status=503)
                return
            try:
                scan_id = (parse_qs(parsed.query).get("scan_id") or [""])[0]
                self._send_json(self._scan_request_service.status(scan_id))
            except ScanRequestError as exc:
                self._send_json({"error": str(exc)}, status=404)
        elif parsed.path == "/api/rules":
            try:
                self._send_json(self._rule_service.payload(parsed.query))
            except Exception as exc:
                self._send_json({"error": str(exc), "rules": []}, status=400)
        elif parsed.path == "/api/wiki/status":
            try:
                self._send_json(self._wiki_control_service.status_payload())
            except Exception:
                self._send_json(
                    {"error": "Wiki status is unavailable.", "available": False},
                    status=400,
                )
        elif parsed.path == "/api/wiki/query":
            try:
                self._send_json(self._wiki_control_service.query_payload(parsed.query))
            except ValueError as exc:
                message = str(exc)
                safe_prefixes = (
                    "unsupported Wiki query fields",
                    "subject",
                    "fact_kind",
                    "candidate_file",
                    "max_tokens",
                )
                self._send_json(
                    {
                        "error": (
                            message[:500]
                            if message.startswith(safe_prefixes)
                            else "Wiki query is unavailable."
                        )
                    },
                    status=400,
                )
            except Exception:
                self._send_json({"error": "Wiki query is unavailable."}, status=400)
        elif parsed.path == "/api/cpg_status":
            self._handle_cpg_status()
        elif parsed.path == "/api/source_snippet":
            self._handle_source_snippet(parsed)
        elif parsed.path == "/api/user_config/warnings":
            self._handle_get_warnings()
        elif parsed.path == "/api/user_config/workbook/download":
            self._handle_user_config_workbook_download()
        elif parsed.path == "/api/user_config/workbook":
            self._handle_user_config_workbook_get()
        elif parsed.path.startswith("/api/user_config/"):
            self._handle_user_config_get()
        else:
            super().do_GET()

    def do_POST(self):
        if not self._same_origin_write() or not self._bind_project():
            return
        if self._knowledge_route("POST"):
            return
        try:
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length < 0:
                raise ValueError("negative Content-Length")
        except ValueError:
            self.close_connection = True
            self._send_json({"success": False, "error": "Invalid Content-Length"}, status=400)
            return
        if self.path.startswith(("/api/jobs", "/api/schedules", "/api/projects")) and content_length > 64 * 1024:
            self._send_json({"error": "作业请求过大", "code": "invalid_request"}, status=413)
            self.close_connection = True
            return
        if self.path.startswith("/api/semantics") and content_length > 2 * 1024 * 1024:
            self._send_json({"error": "项目原语请求超过 2 MiB。"}, status=413)
            self.close_connection = True
            return
        if self.path.startswith("/api/import_reviews") and content_length > MAX_IMPORT_BYTES * 2:
            self._send_json({"error": "导入请求过大"}, status=413)
            self.close_connection = True
            return
        post_data = self.rfile.read(content_length)
        if self._legacy_semantics_blocked(urlparse(self.path).path):
            return
        if self.path == "/api/user_config/workbook/import":
            self._handle_user_config_workbook_import(post_data)
            return
        try:
            payload = json.loads(post_data or b"{}")
            del post_data
        except (json.JSONDecodeError, UnicodeError):
            self._send_json({"success": False, "error": "Invalid JSON"}, status=400)
            return

        if not isinstance(payload, dict):
            self._send_json(
                {"success": False, "error": "request must be an object", "code": "invalid_request"},
                status=400,
            )
            return

        if self.path.startswith("/api/semantics/"):
            if self.headers.get_content_type() != "application/json":
                self._send_json({"error": "项目原语操作需要 application/json 请求。"}, status=400)
                return
            if self.path == "/api/semantics/confirmation":
                self._assistant_confirmation(payload.get("review_id"), payload)
                return
            status, response = self._semantics_service.post(self.path, payload)
            self._send_json(response, status=status)
            return

        if self.path.startswith("/api/projects/") and self.project_library:
            try:
                if self.headers.get_content_type() != "application/json":
                    raise ValueError("项目操作需要 application/json 请求")
                if self.path == "/api/projects/open":
                    result = self.project_library.open(payload.get("path", ""))
                elif self.path == "/api/projects/create":
                    result = self.project_library.create(payload)
                elif self.path == "/api/projects/pack":
                    from ..common.bundle_pack import pack_project

                    raw_cfg = str(payload.get("config_path") or "").strip()
                    if not raw_cfg:
                        raise ValueError("请指定要导出的 zscope.yaml 路径")
                    raw_out = str(payload.get("output_path") or "").strip()
                    result = pack_project(
                        Path(raw_cfg),
                        Path(raw_out) if raw_out else None,
                        include_secrets=bool(payload.get("include_secrets", True)),
                        include_cache=bool(payload.get("include_cache", False)),
                    )
                elif self.path == "/api/projects/unpack":
                    from ..common.bundle_pack import unpack_project

                    raw_arc = str(payload.get("archive_path") or "").strip()
                    raw_dest = str(payload.get("destination") or "").strip()
                    if not raw_arc or not raw_dest:
                        raise ValueError("请指定项目包路径和目标目录")
                    result = unpack_project(Path(raw_arc), Path(raw_dest))
                else:
                    self.send_error(404)
                    return
                self._send_json(result)
            except (OSError, ValueError, TypeError, KeyError) as exc:
                self._send_json({"error": str(exc)}, status=400)
            return

        if self.path in {"/api/jobs", "/api/schedules"} or self.path.startswith(("/api/jobs/", "/api/schedules/")):
            if self._scan_jobs_http_service is None:
                self._send_json({"error": "持久作业服务不可用", "code": "unavailable"}, status=503)
                return
            status, response = self._scan_jobs_http_service.post(self.path, payload)
            self._send_json(response, status=status)
            return

        if self.path in {"/api/business_review", "/api/acceptance/dispositions", "/api/save_findings"}:
            from ..orchestration.validation_store import READ_ONLY_MESSAGE, has_partial_identity

            items = payload.get("issues") if isinstance(payload, dict) and self.path == "/api/save_findings" else [payload]
            if isinstance(items, list) and any(has_partial_identity(item) for item in items):
                self._send_json({"success": False, "error": READ_ONLY_MESSAGE}, status=409)
                return

        if self.path == "/api/business_review":
            from ..config.protocol_feedback import ProtocolAnswerConflict

            try:
                result = ReportReviewService(self._report_feedback_service).save_business_review(payload)
                self._send_json(result)
            except ProtocolAnswerConflict as exc:
                self._send_json({"success": False, "error": str(exc)}, status=409)
            except (ValueError, KeyError, TypeError) as exc:
                self._send_json({"success": False, "error": str(exc)}, status=400)
            except Exception as exc:
                self._send_json({"success": False, "error": f"业务前提保存失败：{exc}"}, status=500)
            return
        if self.path == "/api/acceptance/dispositions":
            if self._acceptance_review_service is None:
                self._send_json({"error": "项目处置服务不可用", "code": "unavailable"}, status=503)
                return
            status, response = self._acceptance_review_service.post(payload)
            self._send_json(response, status=status)
            return
        if self.path in {"/api/import_reviews", "/api/import_reviews/resolve"}:
            import_id = payload.get("import_id") if isinstance(payload, dict) else None
            if not isinstance(import_id, str) or len(import_id) > 128:
                import_id = None
            active = self._report_feedback_service.import_progress

            def publish(stage, processed, total):
                active[import_id] = {"stage": stage, "processed": processed, "total": total}

            try:
                result = ReportReviewService(self._report_feedback_service).import_reviews(
                    payload,
                    resolve=self.path.endswith("/resolve"),
                    progress=publish if import_id else None,
                )
                self._send_json(result)
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=400)
            except Exception as exc:
                self._send_json({"success": False, "error": f"复核保存失败：{exc}"}, status=500)
            finally:
                if import_id:
                    active.pop(import_id, None)
            return
        if self.path == "/api/config":
            content = payload.get("content", "")
            try:
                response = self._config_service.write_text(content)
            except Exception as exc:
                self._send_json({"success": False, "error": str(exc)}, status=400)
                return
            self._send_json(response)
        elif self.path == "/api/config/structured":
            data = payload.get("config")
            if not isinstance(data, dict):
                self._send_json({"success": False, "error": "config must be an object"}, status=400)
                return
            try:
                self._config_service.save_document(data)
            except Exception as exc:
                self._send_json({"success": False, "error": str(exc)}, status=400)
                return
            self._send_json({"success": True, **self._config_service.structured_payload()})
        elif self.path == "/api/save_findings":
            try:
                updates = payload.get("issues", [])
                if not isinstance(updates, list):
                    self._send_json(
                        {"success": False, "error": "Issues must be a list"}, status=400
                    )
                    return
                response_payload = self._report_feedback_service.save_validation_feedback(
                    updates,
                    persist_snapshots=payload.get("persist_snapshots", True) is not False,
                    save_scope=str(payload.get("save_scope") or "full"),
                )
            except Exception as exc:
                self._send_json({"success": False, "error": str(exc)}, status=500)
                return
            self._send_json(response_payload)
        elif self.path == "/api/scan":
            if self._scan_request_service is None:
                self._send_json(
                    {"success": False, "error": "scan service is unavailable"}, status=503
                )
                return
            if not isinstance(payload, dict):
                self._send_json(
                    {"success": False, "error": "request must be an object"}, status=400
                )
                return
            unknown = sorted(set(payload) - {"scan_depth"})
            if unknown:
                self._send_json(
                    {"success": False, "error": f"unsupported scan request fields: {unknown}"},
                    status=400,
                )
                return
            try:
                response = self._scan_request_service.start(
                    scan_depth=payload.get("scan_depth"),
                )
            except (ScanRequestError, ValueError) as exc:
                self._send_json({"success": False, "error": str(exc)}, status=400)
                return
            self._send_json({"success": True, **response}, status=202)
        elif self.path == "/api/build_cpg":
            self._handle_build_cpg(payload)
        elif self.path == "/api/clear_warnings":
            self._handle_clear_warnings()
        elif self.path == "/api/user_config/workbook":
            self._handle_user_config_workbook_post(payload)
        elif self.path.startswith("/api/user_config/"):
            self._handle_user_config_post(payload)
        else:
            self.send_error(404)

    def do_DELETE(self):
        if not self._same_origin_write() or not self._bind_project():
            return
        if self._knowledge_route("DELETE"):
            return
        if self._legacy_semantics_blocked(urlparse(self.path).path):
            self.close_connection = True
            return
        try:
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length < 0:
                raise ValueError("negative Content-Length")
        except ValueError:
            self.close_connection = True
            self._send_json({"success": False, "error": "Invalid Content-Length"}, status=400)
            return
        post_data = self.rfile.read(content_length) if content_length else b"{}"
        try:
            payload = json.loads(post_data or b"{}")
        except (json.JSONDecodeError, UnicodeError):
            self._send_json({"success": False, "error": "Invalid JSON"}, status=400)
            return
        if not isinstance(payload, dict):
            self._send_json({"success": False, "error": "request must be an object"}, status=400)
            return
        if self.path.startswith("/api/user_config/"):
            self._handle_user_config_delete(payload)
        else:
            self.send_error(404)

    # ── CPG handlers ──

    def _handle_cpg_status(self):
        self._send_json(self._cpg_service.status_payload())

    def _handle_build_cpg(self, payload):
        status, response_payload = self._cpg_service.build()
        self._send_json(response_payload, status=status)

    def _handle_clear_warnings(self):
        status, payload = self._user_config_service.clear_warnings()
        self._send_json(payload, status=status)

    def _handle_get_warnings(self):
        self._send_json(self._user_config_service.warnings_payload())

    def _send_offline_report(self, service, params):
        if "download_id" in params:
            item = self._report_feedback_service.prepared_downloads.claim(params["download_id"][0])
            if item is None:
                self._send_json({"error": "下载已过期或已领取，请重新导出。"}, status=410)
                return
            stream, length, parts = item
            with stream:
                self._send_zip(stream, length, parts)
            return
        export_id = (params.get("export_id") or [""])[0]
        active = self._report_feedback_service.export_progress

        def publish(processed, total, parts):
            active[export_id] = {"processed": processed, "total": total, "parts": parts}

        # Validate every document before sending 200. Spill large archives to an
        # anonymous temporary file and close it on failure or client disconnect.
        with ExitStack() as files:
            output = files.enter_context(tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024))
            try:
                parts = service.write_offline_report(
                    output,
                    split=params.get("split") == ["1"],
                    progress=publish if export_id else None,
                )
            finally:
                if export_id:
                    active.pop(export_id, None)
            length = output.tell()
            output.seek(0)
            if params.get("delivery") == ["browser"] and length >= NATIVE_DOWNLOAD_BYTES:
                download_id = self._report_feedback_service.prepared_downloads.offer(
                    output, length, parts
                )
                if download_id:
                    files.pop_all()  # The download or expiration timer now closes the file.
                    self._send_json({"download_id": download_id, "bytes": length, "parts": parts})
                    return
            self._send_zip(output, length, parts)

    def _send_zip(self, stream, length, parts):
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Disposition", 'attachment; filename="zscope-report.zip"')
        self.send_header("Content-Length", str(length))
        self.send_header("X-ZScope-Report-Parts", str(parts))
        self.end_headers()
        shutil.copyfileobj(stream, self.wfile, length=256 * 1024)

    def _handle_source_snippet(self, parsed):
        status, payload = self._source_snippet_service.snippet_payload(parsed.query)
        self._send_json(payload, status=status)
        return

    # ── User config CRUD handlers ──

    def _handle_user_config_workbook_get(self):
        self._send_json(self._workbook_service.payload())

    def _handle_user_config_workbook_download(self):
        try:
            data = self._workbook_service.download_bytes()
        except RuntimeError as exc:
            self._send_json({"success": False, "error": str(exc)}, status=400)
            return
        except OSError as exc:
            self._send_json({"success": False, "error": str(exc)}, status=500)
            return
        self.send_response(200)
        self.send_header(
            "Content-type",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        self.send_header(
            "Content-Disposition", f'attachment; filename="{USER_CONFIG_WORKBOOK_NAME}"'
        )
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle_user_config_workbook_import(self, data: bytes):
        try:
            payload = self._workbook_service.import_bytes(data)
        except ValueError as exc:
            self._send_json({"success": False, "error": str(exc)}, status=400)
            return
        except Exception as exc:
            self._send_json({"success": False, "error": str(exc)}, status=400)
            return
        self._send_json({"success": True, **payload})
        return

    def _handle_user_config_workbook_post(self, payload):
        try:
            workbook_payload_data = self._workbook_service.write_payload(payload)
        except ValueError as exc:
            self._send_json({"success": False, "error": str(exc)}, status=400)
            return
        except OSError as exc:
            self._send_json({"success": False, "error": str(exc)}, status=500)
            return
        except RuntimeError as exc:
            self._send_json({"success": False, "error": str(exc)}, status=400)
            return
        self._send_json({"success": True, **workbook_payload_data})
        return

    def _get_config_resource(self):
        """Extract resource name from /api/user_config/<resource>."""
        parts = self.path.strip("/").split("/")
        return parts[2] if len(parts) >= 3 else ""

    def _handle_user_config_get(self):
        status, payload = self._user_config_service.list_resource(self._get_config_resource())
        if status == 404:
            self.send_error(404)
            return
        self._send_json(payload, status=status)

    def _legacy_semantics_blocked(self, path):
        if not path.startswith("/api/user_config/") or path == "/api/user_config/warnings":
            return False
        try:
            applicable = self._semantics_service.location() is not None
        except (ValueError, OSError):
            applicable = False
        if applicable:
            self._send_json({"error": "C/C++ 执行语义已迁移至项目原语，请使用原语引导；旧工作簿可单向导入。", "code": "semantics_moved", "url": "/#tab=semantics"}, status=410)
        return applicable

    def _handle_user_config_post(self, payload):
        status, response_payload = self._user_config_service.upsert_resource(
            self._get_config_resource(),
            payload,
        )
        if status == 404:
            self.send_error(404)
            return
        self._send_json(response_payload, status=status)

    def _handle_user_config_delete(self, payload):
        status, response_payload = self._user_config_service.delete_resource(
            self._get_config_resource(),
            payload,
        )
        if status == 404:
            self.send_error(404)
            return
        self._send_json(response_payload, status=status)


def run_server(
    code_index=None,
    user_config_store=None,
    project_config=None,
    snapshot_store=None,
    config_path=None,
    scan_depth=None,
    host="0.0.0.0",
    port=PORT,
    project_picker=False,
):
    global _config_service, _rule_service, _wiki_control_service, _workbook_service, _user_config_service, _cpg_service, _source_snippet_service, _report_feedback_service, _scan_request_service, _acceptance_review_service, _scan_jobs_http_service
    global _project_library, _semantics_service
    _project_library = None
    if project_picker:
        from .projects import ProjectLibrary

        _project_library = ProjectLibrary(scan_depth=scan_depth)
        if config_path:
            opened = _project_library.open(str(Path(config_path).resolve()))
            _project_library.initial_project_id = opened["project"]["project_id"]
        try:
            DashboardHttpServer(handler_class=ZScopeHandler, web_dir=WEB_DIR, host=host, port=port).serve_forever()
        finally:
            _project_library.close()
        return
    config_file_path = (
        Path(config_path).resolve() if config_path else Path(CONFIG_FILENAME).resolve()
    )
    _semantics_service = SemanticsService(config_file_path)
    _config_service = web_services.ConfigService(
        config_file_path,
        default_name=CONFIG_FILENAME,
        scan_depth=scan_depth,
    )
    _rule_service = web_services.RuleService(config_file_path, default_name=CONFIG_FILENAME)
    _wiki_control_service = web_services.WikiControlService(
        config_file_path, default_name=CONFIG_FILENAME
    )
    _workbook_service = web_services.WorkbookService(user_config_store)
    _user_config_service = web_services.UserConfigService(user_config_store)
    _cpg_service = web_services.CpgService(code_index, project_config)
    _source_snippet_service = web_services.SourceSnippetService(project_config)
    _report_feedback_service = web_services.ReportFeedbackService(
        user_config_store,
        snapshot_store,
        report_filename=REPORT_FILENAME,
        project_config=project_config,
    )
    worker = None
    review_config = getattr(project_config, "review_memory", None)
    if (review_config is not None and review_config.mode in {"extract", "active"}
            and review_config.extraction == "auto_extract"
            and _report_feedback_service.review_memory_store is not None):
        from ..review_memory.worker import ReviewMemoryWorker
        from ..cli.review_memory import _llm_client
        from ..config.config import ConfigLoader
        worker_config = ConfigLoader.load(str(config_file_path))
        worker = ReviewMemoryWorker(
            _report_feedback_service.review_memory_store,
            llm_client_factory=lambda: _llm_client(worker_config),
            llm_enabled=review_config.llm_enabled,
        )
        worker.start()
    _scan_request_service = ScanRequestService(
        config_file_path,
        default_scan_depth=scan_depth,
    )
    _acceptance_review_service = AcceptanceReviewService(_report_feedback_service, config_file_path)
    _scan_jobs_http_service = ScanJobsHttpService(config_file_path, _report_feedback_service)
    try:
        DashboardHttpServer(handler_class=ZScopeHandler, web_dir=WEB_DIR, host=host, port=port).serve_forever()
    finally:
        _report_feedback_service.prepared_downloads.close()
        if worker is not None:
            worker.stop()


if __name__ == "__main__":
    run_server()
