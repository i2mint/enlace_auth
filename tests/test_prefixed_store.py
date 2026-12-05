"""PrefixedStore isolation and key-sanitization tests."""

import pytest

from enlace_auth.stores import PrefixedStore, sanitize_key


@pytest.mark.parametrize(
    "key",
    [
        "..",
        "../etc/passwd",
        "a/../b",
        "a\\b",
        "a\x00b",
        "\n",
        "/etc",
        ".hidden",
        "%2e%2e",
        "a%2fb",
        "",
        "a//b",
        "a/./b",
        "a/.",
        "a/",
        "kid//x@example.com",
    ],
)
def test_sanitize_key_rejects_attacks(key):
    with pytest.raises(ValueError):
        sanitize_key(key)


@pytest.mark.parametrize(
    "key",
    ["hello", "foo.json", "under_score", "dash-ok", "a/b/c", "with spaces"],
)
def test_sanitize_key_allows_safe(key):
    assert sanitize_key(key) == key


def test_prefix_isolation():
    base: dict = {}
    alice = PrefixedStore(base, "alice/chord/")
    bob = PrefixedStore(base, "bob/chord/")
    alice["song"] = {"title": "A"}
    bob["song"] = {"title": "B"}
    assert alice["song"]["title"] == "A"
    assert bob["song"]["title"] == "B"
    # Underlying keys are fully qualified.
    assert set(base.keys()) == {"alice/chord/song", "bob/chord/song"}


def test_prefixed_store_iteration_strips_prefix():
    base = {"alice/x/a": 1, "alice/x/b": 2, "bob/x/c": 3}
    s = PrefixedStore(base, "alice/x/")
    assert set(iter(s)) == {"a", "b"}
    assert len(s) == 2
    assert "a" in s and "c" not in s


def test_prefixed_store_delete():
    base = {"u/app/k": 1}
    s = PrefixedStore(base, "u/app/")
    del s["k"]
    assert "u/app/k" not in base


def test_prefixed_store_rejects_traversal_keys():
    s = PrefixedStore({}, "u/app/")
    with pytest.raises(ValueError):
        s["../../etc/passwd"] = 1
    with pytest.raises(ValueError):
        _ = s["../secret"]


def test_prefix_must_be_safe():
    with pytest.raises(ValueError):
        PrefixedStore({}, "../evil/")
    with pytest.raises(ValueError):
        PrefixedStore({}, "")


def test_nested_prefixed_store():
    base: dict = {}
    outer = PrefixedStore(base, "tenant/")
    inner = PrefixedStore(outer, "app/")
    inner["key"] = "value"
    assert base["tenant/app/key"] == "value"


# ---------------------------------------------------------------------- #
# File-store robustness (guards added after an OAuth security review)
# ---------------------------------------------------------------------- #


def test_membership_never_raises_on_a_hostile_key(tmp_path):
    """`in` is a predicate; an exception here turns a lookup into a 500."""
    from enlace_auth.stores.backends import make_file_store_factory

    store = make_file_store_factory(str(tmp_path))("codes")
    for hostile in ("../../etc/passwd", "..", "/abs", ".hidden", "a\x00b", ""):
        assert hostile not in store


def test_a_corrupt_record_is_a_miss_not_a_crash(tmp_path):
    """One truncated file used to 500 every request that touched the store."""
    from enlace_auth.stores.backends import make_file_store_factory

    root = tmp_path / "s"
    store = make_file_store_factory(str(root))("codes")
    store["good"] = {"a": 1}
    (root / "codes" / "broken").write_text("{not json")

    assert store["good"] == {"a": 1}
    with pytest.raises(KeyError):
        store["broken"]
    # and iterating/sweeping past it must not explode
    assert sorted(store) == ["broken", "good"]


def test_a_concurrent_delete_reads_as_a_miss_not_a_crash(tmp_path):
    """exists()-then-open is a TOCTOU; callers only guard against KeyError."""
    from enlace_auth.stores.backends import make_file_store_factory

    root = tmp_path / "s"
    store = make_file_store_factory(str(root))("codes")
    store["gone"] = {"a": 1}
    (root / "codes" / "gone").unlink()  # another worker swept it

    with pytest.raises(KeyError):
        store["gone"]
    with pytest.raises(KeyError):
        del store["gone"]


def test_no_two_keys_reach_one_file(tmp_path):
    """``a//b`` and ``a/./b`` must not read or write ``a/b``'s file."""
    from enlace_auth.stores.backends import make_file_store_factory

    users = make_file_store_factory(str(tmp_path))("users")
    users["a/b@x.com"] = {"who": "victim"}
    for alias in ("a//b@x.com", "a/./b@x.com"):
        assert alias not in users
        with pytest.raises(KeyError):
            users[alias]


def test_a_prefix_with_an_empty_segment_is_refused_not_collapsed():
    with pytest.raises(ValueError):
        PrefixedStore({}, "a//b/")
    assert PrefixedStore({}, "a/b").prefix == "a/b/"


def test_a_listing_prefix_may_end_in_a_slash():
    store = PrefixedStore({}, "user/app/")
    store["notes/1"] = 1
    assert list(store.keys_under("notes/")) == ["notes/1"]
    with pytest.raises(ValueError):
        list(store.keys_under("notes//"))


def test_a_segment_too_long_for_the_filesystem_is_refused_not_a_crash(tmp_path):
    from enlace_auth.stores.backends import make_file_store_factory

    with pytest.raises(ValueError):
        sanitize_key("a" * 256)
    assert sanitize_key("a" * 255) == "a" * 255
    codes = make_file_store_factory(str(tmp_path))("codes")
    assert ("x" * 300) not in codes  # a miss, not ENAMETOOLONG


def test_the_dol_backend_holds_nested_keys_under_its_root(tmp_path, monkeypatch):
    """dol.Files with a nested key: the parent directory is made under the root,
    never relative to the process's working directory."""
    pytest.importorskip("dol")
    from enlace_auth.stores.backends import make_file_store_factory

    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    store = make_file_store_factory(str(tmp_path / "root"), use_dol=True)("users")
    store["a/b"] = {"x": 1}
    assert store["a/b"] == {"x": 1}
    assert list(cwd.iterdir()) == []  # nothing made in the cwd
