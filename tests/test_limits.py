import datetime as dt
from zoneinfo import ZoneInfo

import pytest

from kit import KitError, gate, limits, model

BERLIN = ZoneInfo("Europe/Berlin")


@pytest.fixture(autouse=True)
def state(monkeypatch, tmp_path):
    monkeypatch.setattr(model, "STATE", tmp_path)


def parse(**data):
    return limits.parse(data, "targets/x.yml")


def berlin(text, fold=0):
    return dt.datetime.fromisoformat(text).replace(tzinfo=BERLIN, fold=fold)


def test_no_limits():
    assert limits.parse(None, "x") is None
    rate_only = parse(max_requests_per_second=5)
    assert rate_only.is_open(berlin("2027-01-04T12:00"))
    assert rate_only.next_change(berlin("2027-01-04T12:00")) is None
    assert rate_only.summary == "max 5 requests/s"


NIGHTS = {"hours": "22:00-06:00", "days": ["tue", "mon"], "timezone": "Europe/Berlin"}  # 2027-01-04 is a Monday


@pytest.mark.parametrize(
    "now, is_open",
    [
        ("2027-01-04T05:59", False),  # the night that began on Sunday
        ("2027-01-04T21:59", False),
        ("2027-01-04T22:00", True),
        ("2027-01-05T00:00", True),
        ("2027-01-05T05:59", True),
        ("2027-01-05T06:00", False),
        ("2027-01-05T23:00", True),
        ("2027-01-06T05:00", True),  # Wednesday morning, but the window began on Tuesday
        ("2027-01-06T22:30", False),
    ],
)
def test_a_night_belongs_to_the_day_it_starts(now, is_open):
    window = parse(**NIGHTS)
    assert window.is_open(berlin(now)) is is_open
    assert window.is_open(berlin(now).astimezone(dt.timezone.utc)) is is_open


@pytest.mark.parametrize(
    "now, change",
    [
        ("2027-01-04T12:00", "2027-01-04T22:00"),
        ("2027-01-04T22:00", "2027-01-05T06:00"),
        ("2027-01-06T05:00", "2027-01-06T06:00"),
        ("2027-01-06T06:00", "2027-01-11T22:00"),
    ],
)
def test_next_change(now, change):
    assert parse(**NIGHTS).next_change(berlin(now)) == berlin(change)


def test_whole_days_are_joined():
    window = parse(days=["mon", "tue"], timezone="Europe/Berlin")
    assert window.is_open(berlin("2027-01-05T00:00"))
    assert not window.is_open(berlin("2027-01-06T00:00"))
    assert window.next_change(berlin("2027-01-04T10:00")) == berlin("2027-01-06T00:00")
    assert parse(hours="00:00-24:00").next_change(berlin("2027-01-04T10:00")) is None
    evenings = parse(hours="18:00-24:00", timezone="Europe/Berlin")
    assert evenings.next_change(berlin("2027-01-04T19:00")) == berlin("2027-01-05T00:00")


def test_the_clock_that_counts_is_the_local_one():
    window = parse(hours="22:00-06:00", timezone="Europe/Berlin")
    assert window.is_open(dt.datetime(2027, 1, 4, 21, 0, tzinfo=dt.timezone.utc))  # 22:00 in winter
    assert not window.is_open(dt.datetime(2027, 1, 4, 5, 0, tzinfo=dt.timezone.utc))
    assert window.is_open(dt.datetime(2027, 7, 5, 20, 0, tzinfo=dt.timezone.utc))  # 22:00 in summer
    assert not window.is_open(dt.datetime(2027, 7, 5, 4, 0, tzinfo=dt.timezone.utc))


def test_nights_with_a_clock_change():
    window = parse(hours="22:00-06:00", timezone="Europe/Berlin")
    for start, end, length in (("2027-03-27", "2027-03-28", 7), ("2027-10-30", "2027-10-31", 9)):
        opens, closes = berlin(f"{start}T22:00"), berlin(f"{end}T06:00")
        assert closes.astimezone(dt.timezone.utc) - opens.astimezone(dt.timezone.utc) == dt.timedelta(hours=length)
        assert window.next_change(opens) == closes
        assert window.is_open(closes - dt.timedelta(minutes=1)) and not window.is_open(closes)


def minutes_open(window, day):
    start = dt.datetime.fromisoformat(f"{day}T00:00").replace(tzinfo=dt.timezone.utc)
    moments = (start + dt.timedelta(minutes=m) for m in range(0, 360, 10))
    return [m.astimezone(BERLIN).strftime("%H:%M") for m in moments if window.is_open(m)]


def test_a_time_that_does_not_exist_or_exists_twice_never_adds_time():
    # On 2027-03-28 the clock jumps from 02:00 to 03:00.
    assert minutes_open(parse(hours="01:00-02:30", timezone="Europe/Berlin"), "2027-03-28")[-1] < "02:00"
    assert minutes_open(parse(hours="02:30-04:00", timezone="Europe/Berlin"), "2027-03-28")[0] >= "03:00"
    # On 2027-10-31 it goes back from 03:00 to 02:00.
    shown = minutes_open(parse(hours="01:30-02:30", timezone="Europe/Berlin"), "2027-10-31")
    assert shown == sorted(set(shown)) and shown[-1] == "02:20"
    late = minutes_open(parse(hours="02:30-03:30", timezone="Europe/Berlin"), "2027-10-31")
    assert late == ["02:30", "02:40", "02:50", "03:00", "03:10", "03:20"]


def test_summary():
    assert (
        parse(**NIGHTS, max_requests_per_second=20).summary == "Mon, Tue 22:00-06:00 Europe/Berlin, max 20 requests/s"
    )
    assert parse(hours="18:00-24:00").summary == "18:00-24:00 UTC"


@pytest.mark.parametrize(
    "data, message",
    [
        ({}, "needs hours"),
        ([], "needs hours"),
        ({"hour": "1"}, "unknown key 'limits.hour'"),
        ({"hours": "22-6"}, "limits.hours"),
        ({"hours": "22:00-25:00"}, "limits.hours"),
        ({"hours": "24:00-06:00"}, "limits.hours"),
        ({"hours": 1320}, "limits.hours"),
        ({"hours": None}, "limits.hours"),
        ({"hours": "06:00-06:00"}, "same time"),
        ({"days": "mon"}, "limits.days"),
        ({"days": []}, "limits.days"),
        ({"days": ["monday"]}, "limits.days"),
        ({"days": ["mon"], "timezone": "Berlin"}, "limits.timezone"),
        ({"days": ["mon"], "timezone": "../../etc/passwd"}, "limits.timezone"),
        ({"days": ["mon"], "timezone": 1}, "limits.timezone"),
        ({"timezone": "Europe/Berlin"}, "no effect"),
        ({"max_requests_per_second": 0}, "whole number"),
        ({"max_requests_per_second": True}, "whole number"),
        ({"max_requests_per_second": 0.5}, "whole number"),
        ({"max_requests_per_second": "20"}, "whole number"),
        ({"max_requests_per_second": None}, "whole number"),
    ],
)
def test_bad_limits(data, message):
    with pytest.raises(KitError, match=message):
        limits.parse(data, "targets/x.yml")


def test_every_speed_setting_of_bbot_is_known():
    """A new BBOT may bring a module with its own speed. Then RATES needs it."""
    modules = gate.resolve(["-m", "http"]).module_loader.preloaded()
    known = {
        f"modules.{name}.{option}"
        for name, module in modules.items()
        for option in module.get("config", {})
        if option in limits.RATE_OPTIONS
    }
    assert known == {path for path in limits.RATES if path.startswith("modules.")}
    assert limits.UNLIMITABLE <= set(modules)


def test_stop_and_resume():
    assert not limits.stopped("a")
    limits.stop("a")
    assert limits.stopped("a") and not limits.stopped("b")
    limits.stop(None)
    limits.stop(None)
    assert limits.stopped("b")
    limits.resume(None)
    assert limits.stopped("a") and not limits.stopped("b")
    limits.resume("a")
    limits.resume("a")
    assert not limits.stopped("a")


@pytest.mark.parametrize("name", ["../a", "all", "", "A", "a/b"])
def test_a_flag_cannot_leave_its_folder(name):
    with pytest.raises(KitError, match="invalid target name"):
        limits.stop(name)
