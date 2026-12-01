"""Registry of navigation pages so views can link to each other without circular imports."""

from __future__ import annotations

from typing import Any

PAGES: dict[str, Any] = {}


def register(url_path: str, page: Any) -> Any:
    PAGES[url_path] = page
    return page
