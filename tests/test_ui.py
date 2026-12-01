"""UI tests: sign-in flow and role-based navigation (Streamlit AppTest)."""

from __future__ import annotations

import shutil

import pytest
from streamlit.testing.v1 import AppTest

from tests.conftest import ROOT


@pytest.fixture()
def data_dir(tmp_path, monkeypatch):
    shutil.copytree(ROOT / "data" / "seed", tmp_path / "seed")
    monkeypatch.setenv("ACCESSFORGE_DATA_DIR", str(tmp_path))
    return tmp_path


def _app(user_id: str | None = None) -> AppTest:
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60)
    at.session_state["af_intro_played"] = True
    if user_id:
        at.session_state["af_user_id"] = user_id
    return at.run()


def _links(at: AppTest) -> list[str]:
    return [el.proto.label for el in at.get("page_link")]


def test_login_required(data_dir):
    at = _app()
    assert not at.exception
    assert any(t.label == "Password" for t in at.text_input)
    assert not _links(at)


def test_wrong_then_right_password(data_dir):
    at = _app()
    next(t for t in at.text_input if t.label == "Username").input("charlie")
    next(t for t in at.text_input if t.label == "Password").input("wrong")
    next(b for b in at.button if b.label == "Sign in").click().run()
    assert "af_user_id" not in at.session_state and at.error
    next(t for t in at.text_input if t.label == "Username").input("charlie")
    next(t for t in at.text_input if t.label == "Password").input("charlie123")
    next(b for b in at.button if b.label == "Sign in").click().run()
    assert at.session_state["af_user_id"] == "U003"


def test_suspended_user_cannot_sign_in(data_dir):
    at = _app()
    next(t for t in at.text_input if t.label == "Username").input("eve")
    next(t for t in at.text_input if t.label == "Password").input("eve123")
    next(b for b in at.button if b.label == "Sign in").click().run()
    assert "af_user_id" not in at.session_state


def test_employee_sees_no_admin_pages(data_dir):
    at = _app("U003")
    assert not at.exception
    assert _links(at) == ["Files", "My Account"]


def test_admin_sees_admin_pages(data_dir):
    at = _app("U001")
    assert not at.exception
    assert _links(at) == ["Files", "My Account", "Access Control", "Users", "Cloud Storage", "Security"]


@pytest.mark.parametrize("view", ["files", "account", "admin_access", "admin_users", "cloud_storage", "security"])
def test_admin_views_render(data_dir, view):
    at = AppTest.from_string(
        f"import sys; sys.path.insert(0, r'{ROOT}')\nfrom views import {view}\n{view}.render()\n", default_timeout=60
    )
    at.session_state["af_user_id"] = "U001"
    at.run()
    assert not at.exception


def test_theme_css_has_both_palettes():
    from ui.theme import build_css

    light, dark = build_css("light"), build_css("dark")
    assert "--cs-bg:#F6F6F7" in light and "stDataFrame" not in light
    assert "--cs-bg:#0F0F11" in dark and "stDataFrame" in dark  # dark overrides for native widgets


@pytest.mark.parametrize("dark", [False, True])
def test_app_renders_in_both_themes(data_dir, dark):
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60)
    at.session_state["af_intro_played"] = True
    at.session_state["af_user_id"] = "U001"
    at.session_state["af_theme"] = "dark" if dark else "light"
    at.run()
    assert not at.exception
    css = next(m.value for m in at.markdown if "--cs-bg" in m.value)
    assert ("#0F0F11" in css) == dark
    assert any(t.label == "Dark mode" for t in at.toggle)


def test_theme_survives_sign_out(data_dir):
    at = _app("U003")
    next(t for t in at.toggle if t.label == "Dark mode").set_value(True).run()
    assert any("#0F0F11" in m.value for m in at.markdown)
    next(b for b in at.button if b.label == "Sign out").click().run()
    assert "af_user_id" not in at.session_state and at.session_state["af_theme"] == "dark"
    login_toggle = next(t for t in at.toggle if t.label == "Dark mode")
    assert login_toggle.value is True and any("#0F0F11" in m.value for m in at.markdown)
    login_toggle.set_value(False).run()
    assert at.session_state["af_theme"] == "light"
