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


def configure(
    path: Path, profiles: dict[str, Any] | None, env: str | dict[str, str] | None = None
) -> dict[str, Any]:
    from .editor import save_document_data
    from .semantics_workflow import project_activity
    from .support import _expand_env, load_yaml_unique
    from .v3 import parse_user_config_v3_document

    uploaded = _env_input(env)
    if profiles is None and not uploaded:
        raise ValueError("Provide named profiles or env assignments")
    if profiles is not None and (not isinstance(profiles, dict) or not profiles):
        raise ValueError("profiles must be a non-empty mapping")
    with project_activity(path.parent, wait_seconds=0.5):
        document = load_yaml_unique(path)
        location = env_path(path)
        previous = _read(location) or _read(legacy_env_path(path))
        values = {**previous, **uploaded}
        updates = document["llms"] if profiles is None else profiles
        environment = {**os.environ, **previous, **uploaded}
        prefix = "ZSCOPE_" + uuid.uuid4().hex[:16].upper()
        for idx, (name, supplied) in enumerate(updates.items()):
            if not isinstance(supplied, dict):
                raise ValueError(f"Expected an object for profile {name}")
            profile = {**document["llms"].get(name, {}), **supplied}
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
            document["llms"][name] = profile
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
    return {"profiles": list(updates), "env_path": str(location)}
