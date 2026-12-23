"""Files attached to a hot modification: storage, agent hand-off and the copy_file primitive."""

from __future__ import annotations

import io
from types import SimpleNamespace

import pytest
import yaml
from _appkit import seed_lab
from fastapi import UploadFile
from forge.ansible import HotChangeStep, generate_hot_change_playbook
from forge.primitives import compile_primitive_rollback, compile_primitive_step
from test_ui import hx, login

from api import attachments as att
from db.states import LabState


@pytest.fixture
async def ui(client):
    c = await login(client.app)
    c.app = client.app
    yield c
    await c.aclose()


def up(name: str, data: bytes) -> UploadFile:
    return UploadFile(io.BytesIO(data), filename=name)


async def test_save_sanitizes_names_and_keeps_bytes(tmp_path):
    blob = b"MZ\x00\xff\r\n"
    batch, saved = await att.save_attachments(
        tmp_path, "lab", [up("../../etc/{{ x }} é.exe", blob), up("a.txt", b"hi"), up("A.txt", b"yo"), up("", b"")]
    )
    assert batch.parent == tmp_path / "generated" / "lab" / "uploads"
    names = [p.path.rsplit("/", 1)[1] for p in saved]
    assert names == ["_x_e.exe", "a.txt", "A-2.txt"]
    assert (tmp_path / saved[0].path).read_bytes() == blob
    assert [s.is_text for s in saved] == [False, True, True]
    note = att.describe_attachments(saved)
    assert all(s.path in note for s in saved) and "copy_file" in note


async def test_rejected_uploads_leave_nothing_behind(tmp_path, monkeypatch):
    monkeypatch.setattr(att, "MAX_FILE_BYTES", 4)
    for files in ([up("ok", b"1"), up("big", b"12345")], [up("empty", b"")], [up(str(i), b"1") for i in range(11)]):
        with pytest.raises(att.AttachmentError):
            await att.save_attachments(tmp_path, "lab", files)
    assert not list(tmp_path.rglob("uploads/*"))
    assert await att.save_attachments(tmp_path, "lab", [up("", b"")]) == (None, [])


async def test_modify_form_stores_files_and_tells_the_agent(ui, repo_root, monkeypatch):
    lab = await seed_lab(ui.app, "live-up", LabState.DEPLOYED)
    page = (await ui.get(f"/labs/{lab.id}/modify")).text
    assert 'name="files"' in page and 'hx-encoding="multipart/form-data"' in page

    seen: dict = {}

    async def fake_start(_principal, agent, *, lab_id=None, instructions=""):
        seen.update(agent=agent, instructions=instructions)
        if "boom" in instructions:
            raise RuntimeError("boom")
        return SimpleNamespace(id="run-1")

    monkeypatch.setattr(ui.app.state.runner, "start", fake_start)
    url = f"/ui/labs/{lab.id}/modify"

    r = await ui.post(url, data={"instructions": "x" * 12_000}, files=[("files", ("web.zip", b"PK\x00\x01"))], headers=hx(ui))
    assert r.headers["HX-Redirect"].endswith("run=run-1"), r.text
    stored = list((repo_root / "generated").glob("*/uploads/*/web.zip"))
    assert len(stored) == 1 and stored[0].read_bytes() == b"PK\x00\x01"
    # long requests are cut, never the attachment list
    assert len(seen["instructions"]) <= 10_000
    assert stored[0].relative_to(repo_root).as_posix() in seen["instructions"]

    # what a browser sends when no file is picked, and a plain form without the field
    # (raw body: httpx drops an empty filename, browsers do send it)
    body = (
        '--B\r\nContent-Disposition: form-data; name="instructions"\r\n\r\na\r\n'
        '--B\r\nContent-Disposition: form-data; name="files"; filename=""\r\n'
        "Content-Type: application/octet-stream\r\n\r\n\r\n--B--\r\n"
    )
    r = await ui.post(url, content=body, headers={**hx(ui), "Content-Type": "multipart/form-data; boundary=B"})
    assert "HX-Redirect" in r.headers and seen["instructions"] == "a"
    r = await ui.post(url, data={"instructions": "b"}, headers=hx(ui))
    assert "HX-Redirect" in r.headers and seen["instructions"] == "b"

    r = await ui.post(url, data={"instructions": "c"}, files=[("files", ("e.txt", b""))], headers=hx(ui))
    assert r.headers["HX-Retarget"] == "#flash" and "empty" in r.text

    with pytest.raises(RuntimeError):  # run refused: its files are removed
        await ui.post(url, data={"instructions": "boom"}, files=[("files", ("z.txt", b"z"))], headers=hx(ui))
    assert not list((repo_root / "generated").glob("*/uploads/*/z.txt"))


async def test_gc_sweeps_ended_runs_and_stale_orphans(tmp_path):
    import os
    import time

    _, [a] = await att.save_attachments(tmp_path, "lab", [up("live.bin", b"x")])
    _, [b] = await att.save_attachments(tmp_path, "lab", [up("dead.bin", b"x")])
    _, [c] = await att.save_attachments(tmp_path, "lab", [up("fresh.bin", b"x")])
    live_batch = (tmp_path / a.path).parent
    dead_batch = (tmp_path / b.path).parent
    fresh_batch = (tmp_path / c.path).parent
    att.link_run(live_batch, "run-live")
    att.link_run(dead_batch, "run-dead")
    # an unclaimed-but-fresh batch (no sidecar) is kept; a stale one is swept
    stale = (tmp_path / "generated" / "lab" / "uploads" / "staleorphan")
    stale.mkdir()
    (stale / "x").write_bytes(b"x")
    old = time.time() - 40 * 60
    os.utime(stale, (old, old))

    async def is_live(run_id):
        return run_id == "run-live"

    removed = await att.gc_uploads(tmp_path, "lab", is_live)
    assert removed == 2
    assert live_batch.is_dir() and fresh_batch.is_dir()
    assert not dead_batch.exists() and not stale.exists()
    assert await att.gc_uploads(tmp_path, "nosuchlab", is_live) == 0


def test_copy_file_primitive_compiles_per_os():
    src = "generated/lab/uploads/abc123/tool.exe"
    win = compile_primitive_step("copy_file", {"src": src, "path": "C:\\Tools\\tool.exe"}, label="t", os_family="windows")
    assert win[-1]["ansible.windows.win_copy"] == {"dest": "C:\\Tools\\tool.exe", "src": f"/repo/{src}"}
    lin = compile_primitive_step("copy_file", {"src": src, "path": "/opt/x/tool", "mode": "0755"}, label="t", os_family="linux")
    assert lin[-1]["ansible.builtin.copy"] == {"dest": "/opt/x/tool", "src": f"/repo/{src}", "mode": "0755"}
    rb = compile_primitive_rollback("copy_file", {"src": src, "path": "/opt/x/tool"}, label="t", os_family="linux")
    assert rb[0]["ansible.builtin.file"]["state"] == "absent"
    for bad in ("/etc/passwd", ".env", "generated/lab/uploads/../secrets.yml", "generated/../uploads/a/b", ""):
        with pytest.raises(ValueError):
            compile_primitive_step("copy_file", {"src": bad, "path": "/x/y"}, label="t", os_family="linux")
    with pytest.raises(ValueError):
        compile_primitive_step("copy_file", {"src": src, "path": "/opt/"}, label="t", os_family="linux")


def test_hot_change_only_accepts_this_labs_uploads(tmp_path):
    parsed = SimpleNamespace(
        spec=SimpleNamespace(
            machines=[SimpleNamespace(id="web01", os=SimpleNamespace(family="linux"))],
            network=SimpleNamespace(supernet="10.0.0.0/8"),
        )
    )
    for lab in ("lab", "other"):
        d = tmp_path / "generated" / lab / "uploads" / "b1"
        d.mkdir(parents=True)
        (d / "f.bin").write_bytes(b"\x00")

    def build(src: str):
        step = HotChangeStep(id="s1", target_machine="web01", primitive="copy_file", params={"src": src, "path": "/opt/f.bin"})
        return generate_hot_change_playbook("p1", [step], parsed, tmp_path / "generated" / "lab")

    apply_pb, _ = build("generated/lab/uploads/b1/f.bin")
    assert "/repo/generated/lab/uploads/b1/f.bin" in apply_pb.read_text()
    assert yaml.safe_load(apply_pb.read_text())
    for bad in ("generated/other/uploads/b1/f.bin", "generated/lab/uploads/b1/missing"):
        with pytest.raises(ValueError, match="not a file uploaded"):
            build(bad)
