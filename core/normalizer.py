import csv
import os
from datetime import datetime


def _parse_timestamp(raw):
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw
    raw = str(raw).strip()
    if not raw or raw.lower() == 'none':
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%d-%b-%Y %H:%M",
                "%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M:%S"):
        try:
            return datetime.strptime(raw, fmt)
        except ValueError:
            continue
    return None


def _infer_action_and_device(incident_id, category, symptom, classification):
    cat  = (category or "").lower()
    sym  = (symptom or "").lower()
    cls  = (classification or "").lower()
    combined = cat + " " + sym + " " + cls

    action = "WRITE" if any(k in combined for k in [
        "write", "unauthorized access", "brute", "ransom",
        "spreading", "worm", "trojan", "bot", "spyware"
    ]) else "READ"

    device_role = "WORKSTATION"
    if   "plc"    in combined: device_role = "PLC"
    elif "scada"  in combined: device_role = "SCADA"
    elif "hmi"    in combined: device_role = "HMI"
    elif "rtu"    in combined: device_role = "RTU"
    elif "server" in cls or "server" in cat: device_role = "SERVER"
    elif any(k in sym for k in ["ransom", "worm", "trojan", "spreading"]):
        device_role = "PLC"

    digits = ''.join(c for c in str(incident_id or "1") if c.isdigit()) or "1"
    last   = (int(digits[-3:]) % 253) + 2
    mid    = int(digits[-5:-3]) % 255 if len(digits) >= 5 else 0
    src_ip = f"10.0.{mid}.{last}"

    return action, device_role, src_ip


def normalize_xlsx(file_path: str) -> list[dict]:
    try:
        import openpyxl
    except ImportError:
        raise RuntimeError("pip install openpyxl")

    wb = openpyxl.load_workbook(file_path, data_only=True)
    ws = wb.active
    rows = list(ws.iter_rows(values_only=True))

    # Find header row: contains "Incident ID" or "SL"
    header_idx = None
    headers = []
    for i, row in enumerate(rows):
        cells_str = [str(c).strip() if c is not None else "" for c in row]
        if any("incident id" in c.lower() or "sl." in c.lower() for c in cells_str):
            header_idx = i
            headers = cells_str   # store as clean strings
            break

    if header_idx is None:
        raise ValueError(f"Cannot find header row in {file_path}")

    # Build column index map: header_name_lower -> column index
    col_map = {h.lower(): i for i, h in enumerate(headers) if h}

    def get_val(row_cells, *names):
        """Return raw cell value for the first matching header name."""
        for name in names:
            for hdr, idx in col_map.items():
                if name.lower() in hdr and idx < len(row_cells):
                    return row_cells[idx]
        return None

    def get_str(row_cells, *names):
        v = get_val(row_cells, *names)
        return str(v).strip() if v is not None else ""

    events = []
    for row in rows[header_idx + 1:]:
        # Skip empty / SL-only rows
        non_empty = [c for c in row if c is not None and str(c).strip() not in ("", "None")]
        if len(non_empty) <= 1:
            continue

        incident_id    = get_str(row, "incident id")
        category       = get_str(row, "category")
        symptom        = get_str(row, "symptom")
        classification = get_str(row, "classification")
        priority       = get_str(row, "priority") or "P3"

        action, device_role, src_ip = _infer_action_and_device(
            incident_id, category, symptom, classification
        )

        timestamp = _parse_timestamp(get_val(row, "log time", "log_time"))
        off_hours = bool(timestamp and (timestamp.hour < 7 or timestamp.hour >= 19))

        events.append({
            "incident_id":    incident_id,
            "caller":         get_str(row, "caller"),
            "location":       get_str(row, "location"),
            "timestamp":      timestamp,
            "status":         get_str(row, "status"),
            "classification": classification,
            "category":       category,
            "priority":       priority,
            "symptom":        symptom,
            "src_ip":         src_ip,
            "action":         action,
            "device_role":    device_role,
            "off_hours":      off_hours,
        })

    return events


def normalize_csv(file_path: str) -> list[dict]:
    events = []
    with open(file_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            timestamp = _parse_timestamp(row.get("log_time", ""))
            off_hours = bool(timestamp and (timestamp.hour < 7 or timestamp.hour >= 19))
            events.append({
                "incident_id":    row.get("incident_id", "").strip(),
                "caller":         row.get("caller", "").strip(),
                "location":       row.get("location", "").strip(),
                "timestamp":      timestamp,
                "status":         row.get("status", "").strip(),
                "classification": row.get("classification", "").strip(),
                "category":       row.get("category", "").strip(),
                "priority":       row.get("priority", "P3").strip(),
                "symptom":        row.get("symptom", "").strip(),
                "src_ip":         row.get("src_ip", "").strip(),
                "action":         row.get("action", "").strip().upper(),
                "device_role":    row.get("device_role", "").strip().upper(),
                "off_hours":      off_hours,
            })
    return events


def normalize_file(file_path: str) -> list[dict]:
    ext = os.path.splitext(file_path)[1].lower()
    if ext in (".xlsx", ".xls"):
        return normalize_xlsx(file_path)
    return normalize_csv(file_path)