"""Background extraction worker for Web Review Memory feedback."""

from __future__ import annotations

import threading
from typing import Any

from .extractor import extract_with_llm, proposal_from_record
from .identity import review_subject_id
from .lifecycle import qualify_and_activate, qualify_for_advisory


class ReviewMemoryWorker:
    def __init__(self, store: Any, *, llm_client_factory: Any = None, llm_enabled: bool = True):
        self.store = store
        self.llm_client_factory = llm_client_factory
        self.llm_enabled = llm_enabled
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="zscope-review-memory", daemon=True)

    def start(self) -> None:
        self.store.recover_extraction_jobs()
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        self._thread.join(timeout)

    def _run(self) -> None:
        while not self._stop.is_set():
            job = self.store.claim_extraction_job()
            if job is None:
                self._stop.wait(0.25)
                continue
            errors = []
            try:
                client = self.llm_client_factory() if self.llm_enabled and self.llm_client_factory else None
            except Exception as exc:
                self.store.update_extraction_job(job, status="failed", error=str(exc))
                continue
            loaded_records = []
            for review_id in job["review_ids"]:
                record = self.store.get_record(str(review_id))
                if record is None:
                    errors.append({"review_id": review_id, "error": "review record not found"})
                    continue
                if record["status"] in {"local_only", "superseded"}:
                    continue
                loaded_records.append((review_id, record))
            llm_targets = [
                (review_id, record)
                for review_id, record in loaded_records
                if client is not None and record.get("user_rebuttal")
            ]
            prefetched: dict[str, tuple[Any, Exception | None]] = {}
            if client is not None and len(llm_targets) > 1:
                total_cap_fn = getattr(client, "total_endpoint_capacity", None)
                capacity = int(total_cap_fn() if callable(total_cap_fn) else 1)
                workers = min(len(llm_targets), max(1, capacity), 16)
                if workers > 1:
                    from concurrent.futures import ThreadPoolExecutor

                    def _extract_one(pair: tuple[Any, dict[str, Any]]) -> tuple[str, Any, Exception | None]:
                        rid, rec = pair
                        try:
                            return str(rid), extract_with_llm(rec, client), None
                        except Exception as exc:
                            return str(rid), None, exc

                    with ThreadPoolExecutor(max_workers=workers) as pool:
                        for rid, prop, err in pool.map(_extract_one, llm_targets):
                            prefetched[rid] = (prop, err)
            for review_id, record in loaded_records:
                try:
                    if client is None and record.get("rebuttal_quality") == "pending_audit":
                        raise ValueError("LLM quality audit unavailable")
                    rid_key = str(review_id)
                    if rid_key in prefetched:
                        proposal, prefetched_err = prefetched[rid_key]
                        if prefetched_err is not None:
                            raise prefetched_err
                    else:
                        proposal = (
                            extract_with_llm(record, client)
                            if client is not None and record.get("user_rebuttal")
                            else proposal_from_record(record)
                        )
                    if qualify_for_advisory(proposal):
                        proposal = qualify_and_activate(proposal)
                    proposal["review_subject_id"] = str(record.get("review_subject_id") or review_subject_id(record))
                    self.store.save_extraction(record, proposal)
                except Exception as exc:
                    if self.store.fail_extraction(record, str(exc)):
                        errors.append({"review_id": review_id, "error": str(exc)})
            close = getattr(client, "close", None)
            if callable(close):
                close()
            self.store.update_extraction_job(job, status="failed" if errors else "completed", error=str(errors) if errors else "")
