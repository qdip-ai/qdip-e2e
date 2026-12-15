"""Real pinned FE adaptive model → ServiceOps artifact publisher → authorized API.
Synthetic linear series only; this is a security/contract E2E, not accuracy evidence.
"""
from datetime import date, datetime, timedelta, time
from pathlib import Path
import json
import os
import tempfile
import traceback
from unittest.mock import patch
from zoneinfo import ZoneInfo

from future_engine.adaptive_demand import adaptive_horizon
from scripts.profit_workload_shadow import refresh_tenant_directory
from serviceops_api import plans, profit_forecast
from tests.test_http_api import HttpApiTests

WARSAW = ZoneInfo("Europe/Warsaw")


def dataset(org, today, offset, slope):
    days = 128
    start = today - timedelta(days=days)
    origins = []
    for i in range(100, days, 7):
        day = start + timedelta(days=i)
        origins.append({"first_target": day.isoformat(),
                        "captured_at": datetime.combine(day, time.min, tzinfo=WARSAW).isoformat(),
                        "planned_minutes": [0] * 7, "capacity_minutes": [100000] * 7})
    return {"organization_id": org, "first_target": today.isoformat(),
            "actual_minutes": {(start + timedelta(days=i)).isoformat(): offset + i*slope for i in range(days)},
            "origins": origins}


def main():
    fixture = HttpApiTests()
    fixture.setUp()
    try:
        with fixture._core() as core:
            for org, owner in (("tenant-a", "member-owner"), ("tenant-b", "member-owner-b")):
                plans.start_trial(core, org, owner, "pro")
        a, b = fixture.headers(), fixture.headers("subject-owner-b", "tenant-b")
        path = "/api/v1/radar/workload"
        today = datetime.now(WARSAW).date()
        assert len(adaptive_horizon([100+i*10 for i in range(128)], 7)) == 7
        print("SO_FE_REAL_MODEL=PASS", flush=True)
        with tempfile.TemporaryDirectory() as directory:
            inputs, outputs = Path(directory)/"inputs", Path(directory)/"outputs"
            inputs.mkdir()
            outputs.mkdir()
            names = [profit_forecast.artifact_filename(org) for org in ("tenant-a", "tenant-b")]
            da, db = dataset("tenant-a", today, 100, 10), dataset("tenant-b", today, 2000, 20)
            (inputs/names[0]).write_text(json.dumps(da))
            (inputs/names[1]).write_text(json.dumps(db))
            revisions = refresh_tenant_directory(inputs, outputs, adaptive_horizon, today, {})
            assert set(revisions) == set(names)
            aa, ab = [json.loads((outputs/name).read_text()) for name in names]
            assert aa["organization_id"] == "tenant-a" and ab["organization_id"] == "tenant-b"
            assert aa["status"] == ab["status"] == "qualified"
            assert aa["forecast_minutes"] != ab["forecast_minutes"]
            print("SO_FE_TENANT_ARTIFACTS=PASS", flush=True)
            with patch.dict(os.environ, {"SERVICEOPS_FE_ARTIFACT_DIR": str(outputs)}):
                def load(headers):
                    response = fixture.client.get(path, headers=headers)
                    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
                    return response.json()

                def rows():
                    with fixture._core() as core:
                        return sorted(row for row in core.db.iterdump() if row.startswith("INSERT INTO "))

                # Warm the read-side schema before comparing durable business rows.
                first, second = load(a), load(b)
                before = rows()
                for report, artifact in ((first, aa), (second, ab)):
                    assert report["forecast_status"] == "ready"
                    assert "forecast_minutes" not in report["days"][0]
                    assert [d["forecast_minutes"] for d in report["days"][1:]] == artifact["forecast_minutes"][1:]
                assert fixture.client.get(path, headers=fixture.headers("subject-worker")).status_code == 403
                assert fixture.client.get(path, headers=fixture.headers("subject-owner-b", "tenant-a")).status_code == 403
                # A misplaced, otherwise qualified artifact cannot leak A to B.
                (outputs/names[1]).write_text(json.dumps(aa))
                assert load(b)["forecast_status"] == "insufficient_data"
                assert not any("forecast_minutes" in day for day in load(b)["days"])
                assert load(a) == first
                print("SO_FE_API_ISOLATION=PASS", flush=True)

                # Wrong-tenant input and stale date remove the old publication.
                (inputs/names[1]).write_text(json.dumps(da))
                (inputs/names[0]).write_text(json.dumps({**da, "first_target": (today-timedelta(days=1)).isoformat()}))
                revisions = refresh_tenant_directory(inputs, outputs, adaptive_horizon, today, revisions)
                assert not revisions and not list(outputs.iterdir())
                assert all(load(h)["forecast_status"] == "insufficient_data" for h in (a, b))
                assert not any("forecast_minutes" in d for h in (a,b) for d in load(h)["days"])
                print("SO_FE_STALE_AND_MISBOUND_FEED=PASS", flush=True)
                assert rows() == before
                print("SO_FE_NO_MUTATION=PASS", flush=True)
    finally:
        fixture.tearDown()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        frames = traceback.extract_tb(exc.__traceback__)
        print("SO_FE_FAILURE_LINE=" + str(next((f.lineno for f in reversed(frames) if f.filename == __file__), 0)))
        print("SO_FE_FAILURE_TYPE=" + type(exc).__name__)
        raise SystemExit(1)
