"""raw_ref.row is 1-based for every source (schema v0.3)."""

import json

from blast_radius.loaders import load_threatfox_daily


def test_threatfox_daily_row_is_1_based(tmp_path):
    path = tmp_path / "threatfox" / "threatfox-daily-2026-11-16.json"
    path.parent.mkdir()
    items = [{"id": "1", "ioc": "a.test"}, {"id": "2", "ioc": "b.test"}]
    path.write_text(json.dumps({"query_status": "ok", "data": items}), encoding="utf-8")
    rows = list(load_threatfox_daily(path))
    assert [r.raw_ref["row"] for r in rows] == [1, 2]
    # row n is the n-th item in "data"
    assert items[rows[1].raw_ref["row"] - 1]["id"] == "2"
