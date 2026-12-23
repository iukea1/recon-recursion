import json

import pytest

from kit import KitError, model

LAB = "tests/fixtures/lab.lab.20261223-064637"
SECRET = "sk_live_51Hx]zQ 9vTT8aabbccddeeff"


@pytest.fixture(scope="module")
def lab():
    return model.load(LAB)


def test_reads_a_recorded_scan(lab):
    assert (lab.target, lab.profile, lab.finished, lab.at) == ("lab", "lab", True, "2026-12-23T06:46:37Z")
    assert lab.hosts and lab.ports and lab.sites
    for site in lab.sites.values():
        assert site["host"] in lab.hosts


def test_every_host_knows_how_it_was_found(lab):
    assert all(host["path"] and host["path"][0]["text"] for host in lab.hosts.values())


@pytest.mark.parametrize(
    "text",
    [
        f"Verified Secret. Raw result: [{SECRET}]",
        f"Verified Secret. Raw result: [{SECRET}] RawV2 result: [{SECRET}]",
        f"Known Secret Found. Secret Type: [JWT] Secret: [{SECRET}] Product Type: [x] Product: [{SECRET}]",
        f"trufflehog searched HTTP_RESPONSE and found possible secret (FINDING): {SECRET}",
        f'badsecrets module found known JWT secret (FINDING): "{SECRET}"',
        f"Raw result: [line one\n{SECRET}\nline three]",
        f"[FINDING]  Possible Secret Found. Raw result: [{SECRET}] (https://a.example/x.js)\ttrufflehog\t({SECRET})",
        f"template: [token], Extracted Data: [{SECRET},{SECRET}]",
    ],
)
def test_secrets_are_masked(text):
    for part in ("51Hx", "9vTT8", "bbccdd"):
        assert part not in model.mask(text)
    assert part not in json.dumps(model.finding("x", module="trufflehog", description=text))


def test_an_extracted_version_stays_readable():
    assert model.mask("template: [apache], Extracted Data: [2.4.49]").endswith("[2.4.49]")


def test_ids_survive_rescans_but_tell_problems_apart():
    def one(name="Exposed .git", url="https://a.example/.git?x=1", module="git", **extra):
        return model.finding(name, module=module, url=url, **extra)["id"]

    assert one() == one(url="https://a.example/.git?x=2") == one(severity="HIGH")
    assert len({one(), one(name="Other"), one(url="https://b.example/.git"), one(module="nuclei")}) == 4
    leaks = [one(module="trufflehog", description=f"Raw result: [{k}aaaaaaaaaaaaaaaaaa{k}{k}]") for k in "xyz"]
    assert len(set(leaks)) == 3


def test_retirejs_severity_comes_from_its_text():
    found = model.finding("Vulnerable library", module="retirejs", description="Severity: HIGH CVE(s): CVE-2020-11022")
    assert (found["severity"], found["cves"]) == ("HIGH", ["CVE-2020-11022"])


def scan(tmp_path, *lines, name="acme.standard.20260101-000000"):
    folder = tmp_path / name
    folder.mkdir()
    (folder / "output.json").write_text("\n".join(lines))
    return folder


FINISHED = json.dumps({"type": "SCAN", "data_json": {"status": "FINISHED"}})


def test_a_scan_cut_off_mid_line_is_not_finished(tmp_path):
    assert model.load(scan(tmp_path, FINISHED)).finished
    assert not model.load(scan(tmp_path, FINISHED, '{"type": "DNS_', name="acme.standard.20260102-000000")).finished


def test_out_of_scope_things_are_left_out(tmp_path):
    other = {"type": "DNS_NAME", "data": "cdn.other.example", "host": "cdn.other.example", "scope_distance": 1}
    assert model.load(scan(tmp_path, FINISHED, json.dumps(other))).hosts == {}


def test_our_open_bucket_on_a_cloud_domain_counts(tmp_path):
    bucket = {"type": "FINDING", "module": "bucket_amazon", "scope_distance": 2, "host": "acme.s3.amazonaws.com"}
    folder = scan(tmp_path, FINISHED, json.dumps({**bucket, "data_json": {"name": "Open Storage Bucket"}}))
    assert [f["host"] for f in model.load(folder).findings] == ["acme.s3.amazonaws.com"]


def test_places_without_a_certificate_are_known(tmp_path):
    folder = scan(tmp_path, FINISHED)
    assert model.load(folder).silent == frozenset()
    (folder / model.EXTRA).write_text(json.dumps({"silent": ["a.example:443"]}))
    assert model.load(folder).silent == {"a.example:443"}


def test_history_skips_proof_scans_and_other_targets(tmp_path):
    for name in ("acme.standard.20260101-000000", "acme.verify-full.20260102-000000", "acme2.standard.20260103-000000"):
        scan(tmp_path, FINISHED, name=name)
    assert [s.name for s in model.history("acme", tmp_path)] == ["acme.standard.20260101-000000"]


def test_rejects_other_folders(tmp_path):
    with pytest.raises(KitError):
        model.load(tmp_path)
