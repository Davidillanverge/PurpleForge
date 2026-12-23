"""Lab export over the API and the UI."""

from __future__ import annotations

import io
import tarfile

from _appkit import seed_lab

from db.states import LabState


async def test_export_downloads_a_package_even_when_deployed(client, repo_root):
    lab = await seed_lab(client.app, "linux-webapp", LabState.DEPLOYED, spec="generated/linux-webapp/spec.yml")
    before = sorted(p.name for p in (repo_root / "generated" / "linux-webapp").iterdir())
    r = await client.get(f"/api/labs/{lab.id}/export")
    assert r.status_code == 200, r.text
    assert 'filename="linux-webapp-lab.tar.gz"' in r.headers["content-disposition"]
    names = tarfile.open(fileobj=io.BytesIO(r.content)).getnames()
    assert "linux-webapp-lab/lab.sh" in names and "linux-webapp-lab/generated/linux-webapp/deploy.sh" in names
    assert sorted(p.name for p in (repo_root / "generated" / "linux-webapp").iterdir()) == before


async def test_export_errors(client):
    draft = (await client.post("/api/labs", json={"name": "no-spec-lab"})).json()
    assert (await client.get(f"/api/labs/{draft['id']}/export")).status_code == 422
    bare = (await client.post("/api/labs", json={"name": "bare-lab"})).json()
    r = await client.get(f"/api/labs/{bare['id']}/export")
    assert r.status_code == 422 and "export failed" in r.json()["detail"]


async def test_ui_link(client):
    from test_ui import login

    lab = (await client.post("/api/labs", json={"name": "linux-webapp"})).json()
    ui = await login(client.app)
    assert f'href="/labs/{lab["id"]}/export"' in (await ui.get(f"/labs/{lab['id']}")).text
    r = await ui.get(f"/labs/{lab['id']}/export")
    assert r.status_code == 200 and r.headers["content-type"] == "application/gzip"
    await ui.aclose()
