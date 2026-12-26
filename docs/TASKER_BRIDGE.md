# Zero-API Fallback: Notification / Tasker Bridge

If you don't want to capture TLS traffic — or if T-Life certificate pinning / WAF rules prevent direct polling — you can still feed **real-time SyncUP DRIVE alerts** into Home Assistant today using **Android notifications**.

> **What this covers vs. doesn't cover**
> - **Works immediately (no API needed):** Low battery alerts, check-engine / DTC codes (when included in notification text), disturbance/bump alerts, tow alerts, parked / trip-ended events, ignition / trip-started events, and last-updated timestamps.
> - **Limitations:** Push notifications typically do **not** include live GPS latitude/longitude, continuous speed, fuel percentage, or odometer readings. Use `tlife_api` mode (see [`API_DISCOVERY.md`](API_DISCOVERY.md)) when you want full telemetry polling.

---

## Option 1: Home Assistant Companion App + Included Blueprint (Easiest)

1. On your Android phone, open the **Home Assistant Companion App**:
   - **Settings → Companion App → Manage Sensors → Notification Sensors → Last Notification**.
   - Enable the sensor and grant Notification Access when prompted.
   - Add T-Life to the **Allow list** (`com.tmobile.tuesdays`, `com.tmobile.pr.mytmobile`, and optionally legacy `com.tmobile.drive`) so unrelated app notifications stay private.
2. Add the **SyncUP DRIVE** integration in Home Assistant using **Webhook** mode (`webhook`) — this creates a persistent store for your vehicle state.
3. Import the included blueprint:
   [`blueprints/automation/tlife_notification_to_syncup.yaml`](../../blueprints/automation/tlife_notification_to_syncup.yaml)
   - In HA: **Settings → Automations & Scenes → Blueprints → Import Blueprint** (or copy the file into `/config/blueprints/automation/syncup_drive/`).
4. Create an automation from the blueprint, pick your phone's `sensor.*_last_notification`, set your `vehicle_id` (e.g. `my_suv`) and friendly `vehicle_name` (e.g. `Family SUV`).

The blueprint automatically watches T-Life notifications, matches alert keywords (`low battery`, `check engine` / OBD codes like `P0420`, `disturbance`/`bump`, `tow`, `parked`/`trip ended`, `ignition`/`trip started`), and calls `syncup_drive.update_vehicle_state` to update your Home Assistant entities.

---

## Option 2: Android Tasker + HTTP Request (Webhook)

If you use **Tasker** (optionally with **AutoNotification**), you can forward notifications straight to the `syncup_drive` webhook URL without enabling the HA Companion App's `last_notification` sensor.

### Step 1: Get your HA webhook URL
1. Configure **SyncUP DRIVE** in **Webhook** mode (`webhook`) in Home Assistant.
2. Open **Configure** / integration diagnostics (or copy the `webhook_id` shown during setup).
3. Your webhook URL is:
   ```
   https://<your-ha-url>/api/webhook/<webhook_id>
   ```
   *(If you configured a webhook secret, send it in the `X-Webhook-Secret` HTTP header.)*

### Step 2: Create a Tasker Profile
1. **Event → UI → Notification** (or **Plugin → AutoNotification → Intercept**).
2. Owner Application: **T-Life** (`com.tmobile.tuesdays`).
3. Create a Task with **Net → HTTP Request**:
   - **Method:** `POST`
   - **URL:** `https://<your-ha-url>/api/webhook/<webhook_id>`
   - **Headers:**
     ```
     Content-Type: application/json
     X-Webhook-Secret: <optional_secret>
     ```
   - **Body (example for a low-battery or alert notification):**
     ```json
     {
       "vehicle_id": "my_suv",
       "name": "Family SUV",
       "is_online": true,
       "low_battery": true,
       "last_updated": "%TIMEMS"
     }
     ```
     *(Tip: Add separate Tasker tasks or `IF %antext ~ *check engine*` branches for each alert type so each webhook POST sets only the changed fields. The coordinator merges partial webhook updates and preserves prior fields!)*

---

## Quick Test With `curl`

Verify your webhook or automation works before relying on real alerts:

```bash
curl -X POST "https://<your-ha-url>/api/webhook/<webhook_id>" \
  -H "Content-Type: application/json" \
  -H "X-Webhook-Secret: <optional_secret>" \
  -d '{
    "vehicle_id": "my_suv",
    "name": "Family SUV",
    "is_online": true,
    "is_parked": true,
    "ignition_on": false,
    "battery_voltage": 12.6,
    "fuel_level_pct": 72,
    "low_battery": false,
    "check_engine_on": true,
    "dtcs": [{"code": "P0420", "description": "Catalyst System Efficiency Below Threshold"}]
  }'
```

You can also call the service directly from **Developer Tools → Actions** (`syncup_drive.update_vehicle_state`):

```yaml
action: syncup_drive.update_vehicle_state
data:
  vehicle_id: my_suv
  name: Family SUV
  low_battery: true
  disturbance_alert: false
```

To clear an alert later (for example once the car is driven or charged), send `false` for that alert flag (`low_battery: false`, `disturbance_alert: false`, `tow_alert: false`, `check_engine_on: false`).
