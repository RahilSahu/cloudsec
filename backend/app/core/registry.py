"""Provider registry. Built-in providers + ``cloudsec.providers`` entry points."""
from __future__ import annotations

import importlib
import logging
from importlib.metadata import entry_points

from .plugin import ProviderPlugin

log = logging.getLogger(__name__)

BUILTIN = [
    "app.providers.aws.plugin",
    "app.providers.azure.plugin",
    "app.providers.gcp.plugin",
    "app.providers.oci.plugin",
    "app.providers.s3compat.plugin",
    "app.providers.digitalocean.plugin",
    "app.providers.generic.plugin",
]

_registry: dict[str, ProviderPlugin] | None = None


def _load() -> dict[str, ProviderPlugin]:
    reg: dict[str, ProviderPlugin] = {}
    for modname in BUILTIN:
        mod = importlib.import_module(modname)
        plugins = getattr(mod, "PLUGINS", None) or [getattr(mod, "PLUGIN")]
        for p in plugins:
            reg[p.id] = p
    try:
        for ep in entry_points(group="cloudsec.providers"):
            try:
                p = ep.load()
                if isinstance(p, ProviderPlugin):
                    reg[p.id] = p
            except Exception as exc:  # noqa: BLE001
                log.warning("failed to load provider entry point %s: %s", ep.name, exc)
    except Exception:  # noqa: BLE001
        pass
    return reg


def registry() -> dict[str, ProviderPlugin]:
    global _registry
    if _registry is None:
        _registry = _load()
    return _registry


def get_provider(pid: str) -> ProviderPlugin:
    reg = registry()
    if pid not in reg:
        raise KeyError(f"unknown provider '{pid}'")
    return reg[pid]
