import json
import random
import time

import pytest

from kit import ROOT, jpeg, model, visual

REAL = ROOT / "tests/fixtures/shots/page.jpeg"  # a gowitness screenshot of the lab: one line of text on white
WIDE, HIGH = 160, 96  # test pictures, in blocks of 8 pixels


def picture(shade, colour=False, restart=0, wide=WIDE, high=HIGH):
    """A small baseline JPEG in which block (x, y) has brightness shade(x, y). `colour` stores colour at half size."""
    bits, pieces, last, group = [], [], [128, 128, 128], 2 if colour else 1
    groups = [(x, y) for y in range(0, high, group) for x in range(0, wide, group)]

    def block(part, value):
        change, last[part] = value - last[part], value
        size = abs(change).bit_length()
        stored = change if change > 0 else change + (1 << size) - 1
        bits.append(f"{size:04b}" + (f"{stored:0{size}b}" if size else "") + "0")

    def flush():
        text = "".join(bits)
        text += "1" * (-len(text) % 8)
        pieces.append(int(text, 2).to_bytes(len(text) // 8, "big").replace(b"\xff", b"\xff\x00"))
        bits.clear()
        last[:] = [128, 128, 128]

    for number, (x, y) in enumerate(groups, 1):
        for down in range(group):
            for across in range(group):
                block(0, shade(x + across, y + down))
        if colour:
            block(1, 60)
            block(2, 200)
        if number == len(groups) or restart and number % restart == 0:
            flush()
    data = b"".join(b + (bytes([255, 0xD0 + i % 8]) if i < len(pieces) - 1 else b"") for i, b in enumerate(pieces))

    def segment(marker, body):
        return bytes([255, marker]) + (len(body) + 2).to_bytes(2, "big") + bytes(body)

    parts = [(1, 0x22), (2, 0x11), (3, 0x11)] if colour else [(1, 0x11)]
    size = (high * 8).to_bytes(2, "big") + (wide * 8).to_bytes(2, "big")
    return b"".join(
        [
            b"\xff\xd8",
            segment(0xDB, [0] + [8] * 64),
            segment(0xC0, [8, *size, len(parts), *[n for name, factors in parts for n in (name, factors, 0)]]),
            segment(0xC4, [0, 0, 0, 0, 12, *[0] * 12, *range(12)]),
            segment(0xC4, [0x10, 1, *[0] * 15, 0]),
            segment(0xDD, restart.to_bytes(2, "big")) if restart else b"",
            segment(0xDA, [len(parts), *[n for name, _ in parts for n in (name, 0)], 0, 63, 0]),
            data,
            b"\xff\xd9",
        ]
    )


def shop(x, y):
    """A page with a dark header, a picture and columns of text."""
    if y < 8:
        return 30
    if y < 40:
        return 90
    return 255 if x % 40 < 6 else (150, 240, 200)[(x * 7 + y * 3) % 3]


def clock(x, y):
    return 220 if y < 5 and x > 145 else shop(x, y)


def banner(x, y):
    return 200 if y < 6 else shop(x, y - 6)


def black(x, y):
    return 180 if 40 < y < 50 and 40 < x < 120 and (x + y) % 2 else 0


def form(x, y):
    return (90, 200)[(x + y) % 2] if 30 < y < 60 and 60 < x < 100 else 255


@pytest.fixture
def scans(tmp_path, monkeypatch):
    monkeypatch.setattr(model, "SCANS", tmp_path / "scans")
    monkeypatch.setattr(model, "STATE", tmp_path / "state")
    return tmp_path / "scans"


def write(root, name, *pages, status="FINISHED"):
    """pages: dicts with url, title, status, hash, shade (or data for raw bytes, or path)."""
    folder = root / name
    (folder / "shots").mkdir(parents=True)
    events = []
    for number, page in enumerate(pages):
        url = page.get("url", "http://shop.a.test/")
        common = {"host": url.split("/")[2], "port": 80, "scope_distance": 0}
        data = {"url": url, "http_title": page.get("title", ""), "hash": {"body_mmh3": page.get("hash", name)}}
        events.append({"type": "URL", "data_json": data, "tags": [f"status-{page.get('status', 200)}"], **common})
        path = page.get("path", f"shots/{number}.jpeg")
        if "shade" in page or "data" in page:
            (folder / path).write_bytes(page.get("data") or picture(page["shade"]))
        if "shade" in page or "data" in page or "path" in page:
            events.append({"type": "WEBSCREENSHOT", "data_json": {"url": url, "path": path}, **common})
    events.append({"type": "SCAN", "data_json": {"status": status}})
    (folder / "output.json").write_text("\n".join(map(json.dumps, events)) + "\n")
    return folder


OLD, NEW = "a.standard.20260101-000000", "a.standard.20260108-000000"


def compare(scans, before, after):
    write(scans, OLD, before)
    write(scans, NEW, after)
    return visual.compare("a")


# --- reading JPEG files


@pytest.mark.parametrize("colour, restart", [(False, 0), (False, 7), (True, 0), (True, 3)])
def test_a_picture_survives(colour, restart):
    wide, high, grey = jpeg.thumbnail(picture(shop, colour, restart))
    assert (wide, high) == (WIDE, HIGH)
    assert list(grey) == [shop(x, y) for y in range(HIGH) for x in range(WIDE)]


def test_a_real_screenshot():
    wide, high, grey = jpeg.thumbnail(REAL.read_bytes())
    assert (wide, high) == (180, 95)
    assert min(grey[2 * wide : 5 * wide]) < 160  # the heading
    assert min(grey[8 * wide :]) > 250  # the empty rest


def test_unsupported_files_give_none():
    good = picture(shop)
    assert jpeg.thumbnail(good.replace(b"\xff\xc0", b"\xff\xc2", 1)) is None  # progressive
    huge = good.replace((HIGH * 8).to_bytes(2, "big") + (WIDE * 8).to_bytes(2, "big"), b"\xff\xff\xff\xff", 1)
    for data in (b"", b"\xff\xd8", b"\x89PNG\r\n\x1a\n" + bytes(99), good[:-300], huge, good + bytes(jpeg.MAX_BYTES)):
        assert jpeg.thumbnail(data) is None


def test_damaged_files_never_raise_or_hang():
    chance = random.Random(1)
    started = time.monotonic()
    for good in (REAL.read_bytes(), picture(form, True, 5, 32, 32)):
        for _ in range(300):
            data = bytearray(good)
            for _ in range(chance.randint(1, 6)):
                data[chance.randrange(700 if chance.random() < 0.7 else len(data))] = chance.randrange(256)
            result = jpeg.thumbnail(data[: chance.choice((len(data), chance.randrange(len(data))))])
            assert result is None or len(result[2]) == result[0] * result[1]
    assert time.monotonic() - started < 30


# --- comparing two scans


def test_noise_is_ignored(scans):
    plain = visual.signature(picture(shop))
    for noise in (shop, clock, banner):
        assert visual.distance(plain, visual.signature(picture(noise))) < visual.CLEAR / 2
    assert visual.distance(plain, visual.signature(picture(form))) > visual.BIG
    assert compare(scans, {"title": "Shop", "shade": shop}, {"title": "Shop", "shade": clock}) == []


def test_a_clear_change(scans):
    [found] = compare(scans, {"title": "Shop", "shade": shop}, {"title": "Shop - Winter", "shade": form})
    assert found["kind"] == "changed" and found["difference"] >= visual.CLEAR
    assert found["url"] == "http://shop.a.test/" and found["host"] == "shop.a.test"
    assert found["before"] == {"scan": OLD, "file": "shots/0.jpeg", "title": "Shop"}
    assert found["after"] == {"scan": NEW, "file": "shots/0.jpeg", "title": "Shop - Winter"}


@pytest.mark.parametrize(
    "before, after, kind",
    [
        ({"title": "Reports"}, {"title": "Sign in · Reports"}, "new-login"),  # needs no screenshot
        ({"title": "Reports"}, {"title": "Reports", "url": "http://shop.a.test/admin/"}, "new-login"),
        ({"title": "Log in"}, {"title": "Login"}, None),  # it was one before
        ({"title": "Bad Gateway", "status": 502}, {"title": "Login"}, None),  # only back again
        ({"title": "Blog"}, {"title": "Public administration news"}, None),
        ({"title": "Shop", "shade": shop}, {"title": "Hacked By Someone", "shade": black}, "defaced?"),
        ({"title": "Shop"}, {"title": "HaCkeD by Someone"}, "defaced?"),  # no pictures to argue against it
        ({"title": "Shop", "shade": shop}, {"title": "How sites get hacked by bots", "shade": clock}, None),
        ({"title": "Shop", "shade": shop}, {"title": "Zzz qqq", "shade": black}, "defaced?"),
        # The new title names the site, so it is probably a redesign.
        ({"title": "Best prices", "shade": shop}, {"title": "The new Shop", "shade": form}, "changed"),
        ({"title": "Shop", "shade": shop}, {"title": "Welcome to nginx!", "shade": form}, "changed"),
        ({"title": "Shop", "shade": shop}, {"title": "Down for maintenance", "shade": form}, "changed"),
        ({"title": "Shop", "shade": shop}, {"title": "Oops", "status": 503, "shade": form}, "changed"),
        ({"title": "Shop", "shade": shop}, {"title": "Just a moment...", "status": 403, "shade": form}, None),
        ({"title": "Shop", "shade": shop}, {"title": "Shop", "status": 403, "shade": form}, None),
        ({"title": "Shop", "shade": shop}, {"title": "Shop", "shade": lambda x, y: 255}, None),  # not loaded yet
        ({"title": "Shop"}, {"title": "Something else"}, None),
        ({"title": "Shop", "shade": shop}, {"title": "Shop", "data": b"broken"}, None),
    ],
)
def test_verdicts(scans, before, after, kind):
    found = compare(scans, before, after)
    assert [item["kind"] for item in found] == ([kind] if kind else [])
    for item in found:
        assert item["summary"].endswith(".") and len(item["summary"]) < 120


def test_only_the_same_profile_and_finished_scans(scans):
    write(scans, OLD, {"title": "Reports"})
    write(scans, "a.full.20260102-000000", {"title": "Login"})
    write(scans, "a.standard.20260103-000000", {"title": "Login"}, status="ABORTED")
    write(scans, "a.verify-standard.20260104-000000", {"title": "Login"})
    assert visual.compare("a") == []
    write(scans, NEW, {"title": "Login"})
    write(scans, "a.passive.20260109-000000")  # sees no websites, so it must not hide the change
    [found] = visual.compare("a")
    assert (found["before"]["scan"], found["after"]["scan"]) == (OLD, NEW)


@pytest.mark.parametrize(
    "path",
    ["../../secret.jpeg", "../secret.jpeg", "{root}/secret.jpeg", "shots/link.jpeg", "shots", "a\0b", "x" * 5000],
)
def test_files_outside_the_scan_folder_are_refused(scans, path):
    scans.mkdir()
    path = path.format(root=scans)
    (scans / "secret.jpeg").write_bytes(picture(form))
    folder = write(scans, OLD, {"title": "Shop", "path": path})
    (folder / "shots/link.jpeg").symlink_to(scans / "secret.jpeg")
    write(scans, NEW, {"title": "Login", "shade": shop})
    [found] = visual.compare("a")
    assert found["before"]["file"] == "" and found["difference"] is None


def test_two_different_pages_are_not_compared(scans):
    before = {"title": "Shop", "shade": shop, "path": "shots/http---shop.a.test-80-.jpeg"}
    after = {"title": "Shop", "shade": form, "path": "shots/http---shop.a.test-80-basket.jpeg"}
    assert compare(scans, before, after) == []


def test_each_picture_is_read_once(scans, monkeypatch):
    before, after = {"title": "Shop", "shade": shop}, {"title": "Shop", "shade": form}
    first = compare(scans, before, after)
    stored = json.loads((model.STATE / "a" / "shots.json").read_text())
    assert set(stored["shots"]) == {f"{OLD}/shots/0.jpeg", f"{NEW}/shots/0.jpeg"}
    monkeypatch.setattr(jpeg, "thumbnail", lambda data: pytest.fail("read again"))
    assert visual.compare("a") == first
    assert [path.name for path in (model.STATE / "a").iterdir()] == ["shots.json"]


@pytest.mark.parametrize("junk", ["", "[]", '{"version": 1, "shots": 5}', '{"version": 1, "shots": {"%s": 3}}'])
def test_a_damaged_cache_is_rebuilt(scans, junk):
    (model.STATE / "a").mkdir(parents=True)
    (model.STATE / "a" / "shots.json").write_text(junk.replace("%s", f"{OLD}/shots/0.jpeg"))
    assert len(compare(scans, {"title": "Shop", "shade": shop}, {"title": "Shop", "shade": form})) == 1


def test_no_scans_leave_no_trace(scans):
    assert visual.compare("a") == []
    assert not model.STATE.exists()
