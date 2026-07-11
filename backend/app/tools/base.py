from __future__ import annotations
from abc import ABC, abstractmethod
from typing import Any


class Tool(ABC):
    @property
    @abstractmethod
    def name(self) -> str:
        ...

    @property
    @abstractmethod
    def description(self) -> str:
        ...

    @property
    @abstractmethod
    def schema(self) -> dict:
        ...

    @abstractmethod
    async def run(self, target: str, **kwargs: Any) -> list[dict]:
        ...
