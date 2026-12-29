"""Project-scoped model credentials. Values never enter the server's process environment."""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import tempfile
import uuid
from pathlib import Path
from typing import Any, Mapping


def project_id(path: Path) -> str:
    return hashlib.sha256(os.path.normcase(str(path.resolve())).encode()).hexdigest()[:24]


def legacy_env_path(path: Path) -> Path:
    from ..common.layout import state_home

    return state_home() / "envs" / (project_id(path) + ".env")


def env_path(path: Path) -> Path:
    """Project-local credentials file so copying the project carries it optionally."""
    from ..common.layout import env_file

    return env_file(path.resolve().parent)


def _read(path: Path) -> dict[str, str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return {}
    result = {}
    for line in lines:
        key, _, value = line.partition("=")
        if not key.isidentifier() or not isinstance(decoded := json.loads(value), str):
            raise ValueError("Invalid project environment file")
        result[key] = decoded
    return result


def project_environment(path: Path) -> Mapping[str, str]:
    if os.getenv("ZSCOPE_DISABLE_PROJECT_ENV") == "1":
        return os.environ
    current = _read(env_path(path))
    if not current:
        current = _read(legacy_env_path(path))
    return {**current, **os.environ}


def _publish(path: Path, values: dict[str, str]) -> None:
    from ..common.layout import ensure_project_state_dir

    if path.name == "env" and path.parent.name == ".zscope":
        ensure_project_state_dir(path.parent.parent)
    else:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.NamedTemporaryFile(
        dir=path.parent, delete=False, mode="w", encoding="utf-8"
    ) as out:
        candidate = Path(out.name)
        try:
            os.fchmod(out.fileno(), 0o600)
            for key, value in values.items():
                out.write(f"{key}={json.dumps(value)}\n")
            out.flush()
            os.fsync(out.fileno())
            os.replace(candidate, path)
        finally:
            candidate.unlink(missing_ok=True)


def _env_input(raw: str | dict[str, str] | None) -> dict[str, str]:
    if raw is None:
        return {}
    if isinstance(raw, dict):
        if any(not k.isidentifier() or not isinstance(v, str) for k, v in raw.items()):
            raise ValueError("env requires variable names and string values")
        return dict(raw)
    values = {}
    for number, line in enumerate(raw.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.removeprefix("export ").partition("=")
        key, value = key.strip(), value.strip()
        if not sep or not key.isidentifier():
            raise ValueError(f"Expected NAME=value at env line {number}")
        if value.startswith(('"', "'")):
            tokens = shlex.split(value, comments=True)
            if len(tokens) != 1:
                raise ValueError(f"Expected one quoted value at env line {number}")
            value = tokens[0]
        else:
            value = value.partition(" #")[0].rstrip()
        values[key] = value
    return values


def _stash_secret(
    raw_value: Any,
    *,
    var_name: str,
    environment: Mapping[str, str],
    values: dict[str, str],
    label: str,
) -> str:
    from .support import _expand_env

    expanded = _expand_env(raw_value, environment=environment)
    if not isinstance(expanded, str) or not expanded.strip():
        raise ValueError(f"Invalid {label}")
    values[var_name] = expanded
    return "${" + var_name + "}"


def configure(
    path: Path,
    profiles: dict[str, Any] | None,
    env: str | dict[str, str] | None = None,
    *,
    llm_profiles: dict[str, str] | None = None,
    vision_llm_ref: str | None = None,
    set_vision_llm_ref: bool = False,
) -> dict[str, Any]:
    from .editor import save_document_data
    from .semantics_workflow import project_activity
    from .support import _expand_env, load_yaml_unique
    from .v3 import parse_user_config_v3_document

    uploaded = _env_input(env)
    if profiles is None and not uploaded and llm_profiles is None and not set_vision_llm_ref:
        raise ValueError("Provide named profiles, llm_profiles, vision_llm_ref, or env assignments")
    if profiles is not None and (not isinstance(profiles, dict) or not profiles):
        raise ValueError("profiles must be a non-empty mapping")
    if llm_profiles is not None and (
        not isinstance(llm_profiles, dict)
        or not all(isinstance(k, str) and isinstance(v, str) and v.strip() for k, v in llm_profiles.items())
    ):
        raise ValueError("llm_profiles must map role names to non-empty profile names")
    with project_activity(path.parent, wait_seconds=0.5):
        document = load_yaml_unique(path)
        llms_doc = document.setdefault("llms", {})
        if not isinstance(llms_doc, dict):
            raise ValueError("llms must be a mapping")
        location = env_path(path)
        previous = _read(location) or _read(legacy_env_path(path))
        values = {**previous, **uploaded}
        updates = llms_doc if profiles is None and uploaded else (profiles or {})
        environment = {**os.environ, **previous, **uploaded}
        prefix = "ZSCOPE_" + uuid.uuid4().hex[:16].upper()
        for idx, (name, supplied) in enumerate(updates.items()):
            if not isinstance(supplied, dict):
                raise ValueError(f"Expected an object for profile {name}")
            existing = llms_doc.get(name, {}) if isinstance(llms_doc.get(name), dict) else {}
            profile = {**existing, **supplied}
            if "providers" in supplied:
                for flat_key in ("base_urls", "models", "api_key", "api_keys"):
                    profile.pop(flat_key, None)
            elif any(k in supplied for k in ("base_urls", "models", "api_key", "api_keys")):
                profile.pop("providers", None)
            if "providers" in profile:
                raw_providers = profile["providers"]
                if not isinstance(raw_providers, list) or not raw_providers:
                    raise ValueError(f"Invalid providers for profile {name}")
                stashed_providers: list[dict[str, Any]] = []
                for p_idx, raw_provider in enumerate(raw_providers):
                    if not isinstance(raw_provider, dict):
                        raise ValueError(f"Invalid providers[{p_idx}] for profile {name}")
                    provider = dict(raw_provider)
                    if "api_key" in provider and "api_keys" in provider:
                        raise ValueError(
                            f"Profile {name} providers[{p_idx}] must specify either api_key or api_keys"
                        )
                    if "base_url" not in provider:
                        raise ValueError(f"Missing base_url in profile {name} providers[{p_idx}]")
                    provider["base_url"] = _stash_secret(
                        provider["base_url"],
                        var_name=f"{prefix}_{idx}_P{p_idx}_BASE_URL",
                        environment=environment,
                        values=values,
                        label=f"providers[{p_idx}].base_url",
                    )
                    if "api_keys" in provider:
                        raw_keys = _expand_env(provider["api_keys"], environment=environment)
                        if (
                            not isinstance(raw_keys, list)
                            or not raw_keys
                            or not all(isinstance(v, str) and v.strip() for v in raw_keys)
                        ):
                            raise ValueError(f"Invalid providers[{p_idx}].api_keys")
                        key_refs = []
                        for k_idx, key_val in enumerate(raw_keys):
                            var = f"{prefix}_{idx}_P{p_idx}_API_KEY_{k_idx}"
                            values[var] = key_val
                            key_refs.append("${" + var + "}")
                        provider["api_keys"] = key_refs
                    elif "api_key" in provider:
                        provider["api_key"] = _stash_secret(
                            provider["api_key"],
                            var_name=f"{prefix}_{idx}_P{p_idx}_API_KEY",
                            environment=environment,
                            values=values,
                            label=f"providers[{p_idx}].api_key",
                        )
                    else:
                        raise ValueError(
                            f"Missing api_key or api_keys in profile {name} providers[{p_idx}]"
                        )
                    raw_models = provider.get("models")
                    if not isinstance(raw_models, list) or not raw_models:
                        raise ValueError(f"Invalid providers[{p_idx}].models")
                    expanded_models: list[Any] = []
                    for m_idx, item in enumerate(raw_models):
                        if isinstance(item, str):
                            expanded = _expand_env(item, environment=environment)
                            if not isinstance(expanded, str) or not expanded.strip():
                                raise ValueError(f"Invalid providers[{p_idx}].models[{m_idx}]")
                            expanded_models.append(expanded)
                        elif isinstance(item, dict):
                            model_entry = dict(item)
                            if "id" in model_entry:
                                model_entry["id"] = _expand_env(
                                    model_entry["id"], environment=environment
                                )
                            expanded_models.append(model_entry)
                        else:
                            raise ValueError(f"Invalid providers[{p_idx}].models[{m_idx}]")
                    provider["models"] = expanded_models
                    stashed_providers.append(provider)
                profile["providers"] = stashed_providers
                llms_doc[name] = profile
                continue

            if "api_key" in supplied and "api_keys" in supplied:
                raise ValueError(f"Profile {name} must specify either api_key or api_keys")
            if "api_keys" in supplied:
                profile.pop("api_key", None)
            if "api_key" in supplied:
                profile.pop("api_keys", None)
            credential_field = "api_keys" if "api_keys" in profile else "api_key"
            for field in ("base_urls", "models", credential_field):
                if field not in profile:
                    raise ValueError(f"Missing {field} for profile {name}")
                raw = _expand_env(profile[field], environment=environment)
                entries = [raw] if isinstance(raw, str) else raw
                if field == "api_key" and not isinstance(raw, str):
                    raise ValueError("Invalid api_key")
                if field == "api_keys" and not isinstance(raw, list):
                    raise ValueError("Invalid api_keys")
                if (
                    not isinstance(entries, list)
                    or not entries
                    or not all(isinstance(v, str) and v.strip() for v in entries)
                ):
                    raise ValueError(f"Invalid {field}")
                refs = []
                for slot, value in enumerate(entries):
                    var = f"{prefix}_{idx}_{field.upper()}_{slot}"
                    values[var] = value
                    refs.append("${" + var + "}")
                profile[field] = refs[0] if field == "api_key" else refs
            llms_doc[name] = profile
        if llm_profiles is not None:
            scan_doc = document.setdefault("scan", {})
            if not isinstance(scan_doc, dict):
                raise ValueError("scan must be a mapping")
            bindings = dict(scan_doc.get("llm_profiles") or {})
            bindings.update({k: v.strip() for k, v in llm_profiles.items()})
            scan_doc["llm_profiles"] = bindings
        if set_vision_llm_ref:
            project_doc = document.setdefault("project", {})
            if not isinstance(project_doc, dict):
                raise ValueError("project must be a mapping")
            wiki_doc = dict(project_doc.get("wiki") or {})
            if vision_llm_ref is None or not str(vision_llm_ref).strip():
                wiki_doc.pop("vision_llm_ref", None)
            else:
                wiki_doc["vision_llm_ref"] = str(vision_llm_ref).strip()
            project_doc["wiki"] = wiki_doc
        parse_user_config_v3_document(
            path, _expand_env(document, environment={**os.environ, **values})
        )
        _publish(location, values)
        try:
            save_document_data(path, document, expand_environment=False)
        except BaseException:
            _publish(location, previous)
            raise
        # Reclaim superseded credentials once the new document is published.
        from .support import ENV_PATTERN

        names = {m.group(1) or m.group(2) for m in ENV_PATTERN.finditer(json.dumps(document))}
        _publish(location, {key: value for key, value in values.items() if key in names})
    result: dict[str, Any] = {"profiles": list(llms_doc), "env_path": str(location)}
    if isinstance(document.get("scan"), dict) and document["scan"].get("llm_profiles"):
        result["llm_profiles"] = dict(document["scan"]["llm_profiles"])
    if isinstance(document.get("project"), dict) and isinstance(document["project"].get("wiki"), dict):
        if "vision_llm_ref" in document["project"]["wiki"]:
            result["vision_llm_ref"] = document["project"]["wiki"]["vision_llm_ref"]
    return result
