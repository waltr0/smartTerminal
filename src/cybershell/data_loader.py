from __future__ import annotations

import json
from importlib.resources import files
from typing import Any


def load_json_resource(name: str) -> Any:
    """Load a JSON file packaged under cybershell/data.

    Raises a clear, self-describing error if the packaged resource is missing or
    malformed, rather than surfacing a bare traceback to the end user — the most
    likely cause is a broken or partial installation.
    """
    data_path = files("cybershell").joinpath("data").joinpath(name)
    try:
        with data_path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"Packaged data resource {name!r} is missing; the CyberShell "
            "installation looks incomplete. Try reinstalling the package."
        ) from exc
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Packaged data resource {name!r} is not valid JSON ({exc}); the "
            "CyberShell installation may be corrupt. Try reinstalling the package."
        ) from exc

