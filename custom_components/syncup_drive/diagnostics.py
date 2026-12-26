"""Diagnostics support for the T-Mobile SyncUP DRIVE integration."""

from __future__ import annotations

from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.core import HomeAssistant

from .const import (
    CONF_REDACT_COORDINATES,
    DEFAULT_REDACT_COORDINATES,
    TO_REDACT_CONFIG,
    TO_REDACT_COORDS,
    TO_REDACT_DATA,
)
from .coordinator import SyncUpDriveConfigEntry


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: SyncUpDriveConfigEntry
) -> dict[str, Any]:
    """Return diagnostics for a SyncUP DRIVE config entry with sensitive fields redacted."""
    coordinator = entry.runtime_data
    redact_coords = bool(
        entry.options.get(
            CONF_REDACT_COORDINATES,
            entry.data.get(CONF_REDACT_COORDINATES, DEFAULT_REDACT_COORDINATES),
        )
    )

    data_redaction_keys = set(TO_REDACT_DATA)
    if redact_coords:
        data_redaction_keys.update(TO_REDACT_COORDS)

    vehicles_raw = {
        vehicle_id: state.to_dict()
        for vehicle_id, state in (coordinator.data or {}).items()
    }

    return {
        "entry": {
            "entry_id": entry.entry_id,
            "title": entry.title,
            "mode": coordinator.mode,
            "data": async_redact_data(dict(entry.data), TO_REDACT_CONFIG),
            "options": async_redact_data(dict(entry.options), TO_REDACT_CONFIG),
        },
        "coordinator": {
            "last_update_success": coordinator.last_update_success,
            "update_interval_seconds": (
                coordinator.update_interval.total_seconds()
                if coordinator.update_interval is not None
                else None
            ),
            "vehicle_count": len(vehicles_raw),
        },
        "privacy": {
            "coordinates_redacted": redact_coords,
        },
        "vehicles": async_redact_data(vehicles_raw, data_redaction_keys),
    }
