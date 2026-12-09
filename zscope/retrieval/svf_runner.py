"""
SVF execution engine wrapper — runs wpa/saber on merged LLVM bitcode.

核心原则：全局稀疏建图，按需局部查询。
- wpa -ander: Andersen 指针分析（流不敏感，可扩展到百万行）
- saber: 内存泄漏 / UAF / 双重释放检测
"""

import json
import logging
import os
import re
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .indexing_runtime import run_process

logger = logging.getLogger(__name__)


@dataclass
class SvfResult:
    """SVF 单次执行结果。"""
    tool: str  # "wpa" | "saber"
    success: bool = False
    timed_out: bool = False
    output_file: Optional[Path] = None
    stderr: str = ""
    bugs: List[Dict[str, Any]] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)
    raw_stdout: str = ""


class SvfRunner:
    """SVF 工具执行引擎。"""

    def __init__(
        self,
        svf_bin_dir: str = "",
        heap_limit_mb: int = 32768,
        timeout: Optional[float] = 1800.0,
    ):
        self.svf_bin_dir = Path(svf_bin_dir) if svf_bin_dir else None
        self.heap_limit_mb = heap_limit_mb
        self.timeout = timeout
        self.cancel_event = threading.Event()
        self._probe_lock = threading.Lock()
        self._file_checker: Optional[bool] = None

    def _tool_path(self, name: str) -> str:
        """解析 SVF 工具的完整路径。"""
        if self.svf_bin_dir:
            p = self.svf_bin_dir / name
            return str(p)  # An explicit directory must never fall back to PATH.
        return name  # 依赖 PATH

    def validate_llvm(self, llvm_link: str) -> None:
        from .llvm_toolchain import validate_svf_llvm
        validate_svf_llvm(str(self.svf_bin_dir or ""), llvm_link)

    def _make_env(self) -> Dict[str, str]:
        """构建带内存限制和库搜索路径的环境变量。"""
        from .llvm_toolchain import svf_environment
        env = svf_environment(str(self.svf_bin_dir or ""))
        # ulimit 风格的软限制（Linux）；SVF 自身也会检查
        env["SVF_MEMORY_LIMIT"] = str(self.heap_limit_mb)
        if env.get("LD_LIBRARY_PATH"):
            logger.info("SVF LD_LIBRARY_PATH: %s", env["LD_LIBRARY_PATH"])
        return env

    def _run_cmd(self, cmd: List[str], work_dir: Path) -> subprocess.CompletedProcess:
        """执行子进程，统一超时和内存防护。"""
        logger.info("SVF cmd: %s", " ".join(cmd))
        return run_process(  # type: ignore[return-value]
            cmd, cwd=work_dir, output_prefix=work_dir / "analysis",
            env=self._make_env(), timeout=self.timeout,
            memory_limit_mb=self.heap_limit_mb, label=Path(cmd[0]).name,
            cancel=self.cancel_event,
        )

    def run_ander(self, bc_path: Path, output_dir: Path) -> SvfResult:
        """运行 Andersen 指针分析，生成调用图和指针别名信息。

        wpa -ander -dump-callgraph
        输出：callgraph_final.dot
        """
        output_dir.mkdir(parents=True, exist_ok=True)
        result = SvfResult(tool="wpa-ander")
        (output_dir / "callgraph_final.dot").unlink(missing_ok=True)

        cmd = [
            self._tool_path("wpa"),
            "-ander",              # Andersen 包含式指针分析
            "-dump-callgraph",     # 导出间接调用解析后的调用图
            str(bc_path),
        ]

        try:
            proc = self._run_cmd(cmd, output_dir)
            result.metrics = getattr(proc, "metrics", {})
            result.timed_out = bool(result.metrics.get("timed_out"))
            result.stderr = proc.stderr
            result.success = proc.returncode == 0 and not result.timed_out and not result.metrics.get("memory_exceeded")
            # wpa 在 cwd 下生成 .dot 文件
            cg_file = output_dir / "callgraph_final.dot"
            if cg_file.exists():
                result.output_file = cg_file
            logger.info(
                "wpa-ander %s (rc=%d)",
                "succeeded" if result.success else "failed",
                proc.returncode,
            )
        except subprocess.TimeoutExpired:
            logger.error("wpa-ander timed out after %ss", self.timeout)
            result.timed_out = True
            result.stderr = f"Timeout after {self.timeout}s"
        except FileNotFoundError:
            logger.error("wpa not found; check svf_bin_dir config")
            result.stderr = "wpa binary not found"

        return result

    def saber_modes(self, output_dir: Path) -> List[str]:
        with self._probe_lock:
            if self._file_checker is None:
                help_dir = output_dir / "capabilities"
                help_dir.mkdir(parents=True, exist_ok=True)
                probe = self._run_cmd([self._tool_path("saber"), "--help"], help_dir)
                self._file_checker = probe.returncode == 0 and bool(
                    re.search(r"(?m)^\s*--?fileck\s", probe.stdout + probe.stderr)
                )
        return ["leak", "dfree"] + (["fileck"] if self._file_checker else [])

    def run_saber_checker(self, mode: str, bc_path: Path, output_dir: Path) -> SvfResult:
        directory = output_dir / mode
        directory.mkdir(parents=True, exist_ok=True)
        result = SvfResult(tool="saber")
        try:
            proc = self._run_cmd([self._tool_path("saber"), "-" + mode, str(bc_path.resolve())], directory)
            result.metrics = getattr(proc, "metrics", {})
            result.stderr = proc.stderr
            result.raw_stdout = proc.stdout
            result.bugs = self._parse_saber_output(proc.stdout + "\n" + proc.stderr)
            result.timed_out = bool(result.metrics.get("timed_out"))
            result.success = proc.returncode == 0 and not any(result.metrics.get(k) for k in (
                "timed_out", "memory_exceeded", "output_truncated", "cancelled"
            ))
        except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
            result.timed_out = isinstance(exc, subprocess.TimeoutExpired)
            result.stderr = str(exc)
        return result

    @staticmethod
    def assemble_saber(results: Dict[str, SvfResult], output_dir: Path) -> SvfResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        result = SvfResult(tool="saber", success=bool(results))
        with (output_dir / "saber_raw.log").open("w", encoding="utf-8") as log:
            for mode, checker in results.items():
                log.write(f"\n[{mode}]\n{checker.raw_stdout}\n{checker.stderr}")
                metrics = checker.metrics
                result.bugs.extend(checker.bugs)
                result.stderr += checker.stderr
                result.success &= checker.success
                result.timed_out |= checker.timed_out
                result.metrics.setdefault("checkers", {})[mode] = metrics
                for name in ("memory_exceeded", "output_truncated", "timed_out", "cancelled"):
                    result.metrics[name] = bool(result.metrics.get(name) or metrics.get(name))
                for name in ("wall_seconds", "cpu_seconds"):
                    if metrics.get(name) is not None:
                        result.metrics[name] = result.metrics.get(name, 0) + metrics[name]
                if metrics.get("peak_rss_bytes") is not None:
                    result.metrics["peak_rss_bytes"] = max(
                        result.metrics.get("peak_rss_bytes", 0), metrics["peak_rss_bytes"]
                    )
        return result

    def run_saber(self, bc_path: Path, output_dir: Path) -> SvfResult:
        """Direct callers still get an aggregate result with separate processes."""
        checkers = {}
        try:
            for mode in self.saber_modes(output_dir):
                checker = self.run_saber_checker(mode, bc_path, output_dir)
                checkers[mode] = checker
                if not checker.success:
                    break
        except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
            return SvfResult(tool="saber", stderr=str(exc),
                             timed_out=isinstance(exc, subprocess.TimeoutExpired))
        return self.assemble_saber(checkers, output_dir)

    @staticmethod
    def _parse_saber_output(text: str) -> List[Dict[str, Any]]:
        """Keep only coordinates and roles actually printed by the backend."""
        clean = re.sub(r"\x1b\[[0-9;]*m", "", text)
        kinds = {
            "NeverFree": "Memory Leak",
            "PartialLeak": "Partial Memory Leak",
            "DoubleFree": "Double Free",
            "UseAfterFree": "Use After Free",
            "FreeNotMalloc": "Free Not Malloc",
            "FileNeverClose": "fd_leak",
            "FilePartialClose": "fd_leak",
        }
        tokens = [r"\s*".join(re.findall(r"[A-Z][a-z]*", key)) for key in kinds]
        header = re.compile(r"^\s*(" + "|".join(tokens) + r")\s*:", re.I)
        normalized = {key.casefold(): value for key, value in kinds.items()}
        legacy = re.compile(r"^\s*BUG:\s*(.*?)\s+at\b", re.I)
        bugs: List[Dict[str, Any]] = []
        current: Optional[Dict[str, Any]] = None
        for line in clean.splitlines():
            hit, old = header.match(line), legacy.match(line)
            if hit or old:
                kind = normalized["".join(hit[1].split()).casefold()] if hit else old[1]  # type: ignore[index]
                current = {
                    "type": kind,
                    "raw_warning": line.strip(),
                    "parse_completeness": "partial",
                    "backend_path": [],
                    "file": "",
                    "line": 0,
                }
                bugs.append(current)
                if old:
                    location = re.search(r"File:\s*(.*?)\s+Line:\s*(\d+)", line, re.I)
                    if location:
                        current.update(
                            file=location[1],
                            line=int(location[2]),
                            source_file=location[1],
                            source_line=int(location[2]),
                        )
            elif not line.strip() or not re.search(
                r"ICFGNode|^\s*(?:Source|Sink|Path)\b", line, re.I
            ):
                current = None
            if current is None:
                continue
            for blob in re.finditer(r"\{[^{}]*\}", line):
                try:
                    node = json.loads(blob[0])
                    lineno = int(node.get("ln") or node.get("line") or 0)
                except (ValueError, TypeError):
                    continue
                file = node.get("fl") or node.get("file")
                if not isinstance(file, str) or lineno <= 0:
                    continue
                function = str(node.get("fn") or node.get("func") or node.get("function") or "")
                step = {"file": file, "line": lineno, "function": function}
                current["backend_path"].append(step)
                prefix = line[: blob.start()].lower()
                if re.search(r"\bsink\b", prefix):
                    role = "sink"
                elif hit or re.search(r"\bsource\b", prefix):
                    role = "source"
                else:
                    continue
                current.update({role + "_file": file, role + "_line": lineno})
                if function:
                    current[role + "_func"] = function
                if role == "source":
                    current.update(file=file, line=lineno)
                if current.get("source_func") and current.get("sink_func"):
                    current["parse_completeness"] = "complete"
        return bugs
