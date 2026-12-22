import pytest

import disk_cleanup


def test_temp_cleanup_rejects_local_app_data_root(tmp_path, monkeypatch):
    local_app_data = tmp_path / "LocalAppData"
    local_app_data.mkdir()
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    monkeypatch.setattr(
        disk_cleanup.tempfile, "gettempdir", lambda: str(local_app_data)
    )

    with pytest.raises(OSError, match="child directory"):
        disk_cleanup._validated_temp_root()


def test_temp_cleanup_accepts_child_temp_directory(tmp_path, monkeypatch):
    local_app_data = tmp_path / "LocalAppData"
    temp = local_app_data / "Temp"
    temp.mkdir(parents=True)
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    monkeypatch.setattr(disk_cleanup.tempfile, "gettempdir", lambda: str(temp))

    assert disk_cleanup._validated_temp_root() == temp.resolve()


def test_temp_cleanup_only_removes_reviewed_files_and_empty_folders(
    tmp_path, monkeypatch
):
    local_app_data = tmp_path / "LocalAppData"
    temp = local_app_data / "Temp"
    nested = temp / "nested"
    nested.mkdir(parents=True)
    reviewed_file = temp / "reviewed.tmp"
    nested_file = nested / "nested.tmp"
    reviewed_file.write_text("reviewed", encoding="utf-8")
    nested_file.write_text("nested", encoding="utf-8")
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    monkeypatch.setattr(disk_cleanup.tempfile, "gettempdir", lambda: str(temp))

    root, items, errors = disk_cleanup.list_temp_cleanup_items()
    added_after_review = temp / "new.tmp"
    added_after_review.write_text("not reviewed", encoding="utf-8")
    removed, skipped, cleanup_errors = disk_cleanup.delete_user_temp_contents(
        [str(item) for item in items]
    )

    assert root == temp.resolve()
    assert errors == []
    assert removed == 3
    assert skipped == 0
    assert cleanup_errors == []
    assert added_after_review.read_text(encoding="utf-8") == "not reviewed"
