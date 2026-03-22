from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from netool_app.network import DiscoveryResult


CommandHandler = Callable[["AppState", list[str]], int]


@dataclass
class AppState:
    last_discovery: DiscoveryResult | None = None


@dataclass(frozen=True)
class Command:
    name: str
    description: str
    handler: CommandHandler
    aliases: tuple[str, ...] = ()
    usage: str | None = None
    runtime_note: str | None = None
