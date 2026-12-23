"""Cloud exports as the providers' own commands print them, with documentation addresses."""

import datetime as dt
import json

import pytest

from kit import KitError, cloud, intel, model, ranges

NOW = dt.datetime(2026, 12, 20, 12, tzinfo=dt.timezone.utc)
SCANNED = "2026-12-20T10:00:00Z"
ACCOUNT = "111122223333"


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setattr(model, "STATE", tmp_path)
    ranges._loaded.clear()
    ranges.save("aws", [("192.0.2.0/24", "eu-west-1", False), ("192.0.2.128/28", "GLOBAL", True)])
    ranges.save("google", [("198.51.100.0/24", "europe-west3", False)])


def eni(ip, region="eu-west-1"):
    return {"NetworkInterfaceId": "eni-1", "OwnerId": ACCOUNT, "AvailabilityZone": f"{region}a", "Association": {"PublicIp": ip}}


def add(*docs, now=NOW):
    said = []
    cloud.add("t", "\n".join(json.dumps(d) for d in docs), emit=said.append, now=now)
    return said


def compare(hosts, scanned=SCANNED):
    assets = [{"host": host, "ips": ips} for host, ips in hosts.items()]
    return cloud.compare("t", assets, ["example.com"], scanned)


def verdict(ips, host="www.example.com", **options):
    judged = compare({host: ips}, **options)["hosts"].get(host)
    return judged and judged["verdict"]


def test_an_exposed_address_is_yours_missing_or_unknown():
    add({"NetworkInterfaces": [eni("192.0.2.1")]})
    assert verdict(["192.0.2.1"]) == "yours"
    assert verdict(["192.0.2.2"]) == "missing"
    assert verdict(["192.0.2.130"]) == "shared"
    assert verdict(["198.51.100.7"]) == "unknown"  # no Google export
    assert verdict(["203.0.113.1"]) is None  # no known cloud


def test_missing_is_only_said_with_a_complete_and_recent_export():
    add({"NetworkInterfaces": [eni("192.0.2.1", "us-east-1")]})
    assert verdict(["192.0.2.2"]) == "unknown"  # that region was not exported
    add({"NetworkInterfaces": [eni("192.0.2.1")], "NextToken": "more"})
    assert verdict(["192.0.2.2"]) == "unknown"
    add({"NetworkInterfaces": [eni("192.0.2.1")]})
    assert verdict(["192.0.2.2"]) == "missing"
    assert verdict(["192.0.2.2"], scanned="2026-12-01T10:00:00Z") == "unknown"
    assert verdict(["192.0.2.1"], scanned="2026-12-01T10:00:00Z") == "yours"


def test_names_beat_changing_addresses():
    mine, gone = "web-1.eu-west-1.elb.amazonaws.com", "old-2.eu-west-1.elb.amazonaws.com"
    add({"LoadBalancers": [{"LoadBalancerArn": f"arn:aws:elasticloadbalancing:eu-west-1:{ACCOUNT}:loadbalancer/app/web/1",
                            "DNSName": mine, "Scheme": "internet-facing"}]})  # fmt: skip
    assert verdict([mine, "192.0.2.77"]) == "yours"
    judged = compare({"old.example.com": [gone]})["hosts"]["old.example.com"]
    assert judged["verdict"] == "dangling" and judged["text"].startswith("Check this DNS record")
    assert verdict(["d111.cloudfront.net"]) == "unknown"  # no distributions were exported


def test_a_proxied_record_is_matched_by_what_is_behind_it():
    ranges.save("cloudflare", [("203.0.113.0/24", "", True)])
    record = {"id": "1", "name": "www.example.com", "type": "A", "content": "192.0.2.1", "proxied": True}
    add({"NetworkInterfaces": [eni("192.0.2.1")]}, {"result": [record], "success": True, "result_info": {"total_pages": 1}})
    assert verdict(["203.0.113.9"]) == "yours"


def test_what_the_scan_did_not_see():
    zone = {"ResourceRecordSets": [
        {"Name": "forgotten.example.com.", "Type": "A", "ResourceRecords": [{"Value": "192.0.2.9"}]},
        {"Name": "www.example.com.", "Type": "A", "ResourceRecords": [{"Value": "192.0.2.1"}]},
        {"Name": "\\052.example.com.", "Type": "A", "ResourceRecords": [{"Value": "192.0.2.1"}]},
    ]}  # fmt: skip
    add({"NetworkInterfaces": [eni("192.0.2.1"), eni("192.0.2.5")]}, zone)
    rows = compare({"www.example.com": ["192.0.2.1"]})["unseen"]
    assert [(r["name"], r["in_scope"]) for r in rows] == [("forgotten.example.com", True), ("192.0.2.5", False)]


def test_every_documented_form_is_read():
    config = {"accountId": ACCOUNT, "awsRegion": "eu-west-1", "resourceType": "AWS::EC2::EIP", "resourceId": "e",
              "configuration": {"publicIp": "192.0.2.10"}}  # fmt: skip
    docs = [
        {"Results": [json.dumps(config)], "QueryInfo": {}},
        {"Addresses": [{"PublicIp": "192.0.2.11", "AllocationId": "a"}]},
        {"LoadBalancerDescriptions": [{"LoadBalancerName": "c", "DNSName": "c-1.eu-west-1.elb.amazonaws.com"}]},
        {"DistributionList": {"Items": [{"Id": "D", "ARN": f"arn:aws:cloudfront::{ACCOUNT}:distribution/D",
                                         "DomainName": "d1.cloudfront.net", "Aliases": {"Items": ["cdn.example.com"]}}]}},
        {"DBInstances": [{"DBInstanceIdentifier": "db", "PubliclyAccessible": True,
                          "Endpoint": {"Address": "db.x.eu-west-1.rds.amazonaws.com"}}]},
        {"count": 1, "total_records": 1, "skip_token": None, "data": [
            {"id": "/subscriptions/s/ip", "type": "microsoft.network/publicipaddresses", "subscriptionId": "s", "ip": "203.0.113.5"}]},
        [{"type": "Microsoft.Network/dnsZones/A", "fqdn": "az.example.com.", "ARecords": [{"ipv4Address": "203.0.113.6"}]}],
        [{"name": "//compute.googleapis.com/projects/p/i", "assetType": "compute.googleapis.com/Instance", "ancestors": ["projects/1"],
          "resource": {"location": "europe-west3-a", "data": {"networkInterfaces": [{"accessConfigs": [{"natIP": "198.51.100.5"}]}]}}}],
    ]  # fmt: skip
    assert len(add(*docs)) == len(docs)
    judged = compare({ip: [ip] for ip in ("192.0.2.10", "192.0.2.11", "203.0.113.5", "198.51.100.5")})["hosts"]
    assert {j["verdict"] for j in judged.values()} == {"yours"} and len(judged) == 4
    assert compare({"cdn.example.com": []})["hosts"]["cdn.example.com"]["verdict"] == "yours"


def test_secrets_in_an_export_are_never_kept():
    row = {**eni("192.0.2.1"), "Description": "hunter2", "TagSet": [{"Key": "password", "Value": "hunter2"}]}
    txt = {"Name": "example.com.", "Type": "TXT", "ResourceRecords": [{"Value": '"token=hunter2"'}]}
    add({"NetworkInterfaces": [row]}, {"ResourceRecordSets": [txt]})
    assert "hunter2" not in cloud._file("t").read_text()


@pytest.mark.parametrize("text, message", [
    ("", "nothing came in"),
    ("An error occurred", "not JSON"),
    ("[]", "no public addresses"),
    ('{"Functions": []}', "no public addresses"),
    ('{"NetworkInterfaces": [1]}', "unexpected form"),
])  # fmt: skip
def test_a_useless_export_says_what_to_do(text, message):
    with pytest.raises(KitError, match=message):
        cloud.add("t", text, emit=lambda _: None)
    assert cloud.load("t") == {}


def test_provider_lists():
    aws = {"prefixes": [{"ip_prefix": "192.0.2.0/25", "region": "eu-west-1", "service": "AMAZON"},
                        {"ip_prefix": "192.0.2.0/25", "region": "eu-west-1", "service": "EC2"},
                        {"ip_prefix": "192.0.2.0/28", "region": "GLOBAL", "service": "CLOUDFRONT"}], "ipv6_prefixes": []}  # fmt: skip
    ranges.save("aws", ranges._aws(aws))
    assert ranges.owner("192.0.2.1")["shared"] and not ranges.owner("192.0.2.100")["shared"]
    assert ranges.owner("192.0.2.200") is None
    tags = [("AzureCloud.westeurope", "westeurope", ""), ("AzureFrontDoor.Frontend", "", "AzureFrontDoor")]
    nets = ["203.0.113.0/24"], ["203.0.113.0/28"]
    values = [{"name": n, "properties": {"region": r, "systemService": s, "addressPrefixes": net}} for (n, r, s), net in zip(tags, nets)]
    assert add({"changeNumber": 1, "values": values}) == ["Azure address ranges are up to date"]
    assert ranges.owner("203.0.113.1")["shared"] and ranges.owner("203.0.113.99")["region"] == "westeurope"


def test_no_list_is_better_than_a_broken_one(monkeypatch):
    monkeypatch.setattr(intel, "_download", lambda url: b"<html>")
    said = []
    ranges._file("google").unlink()
    ranges.keep_fresh(said.append)
    assert "google" in said[0] and "google" in ranges.missing() and ranges.owner("192.0.2.1")["provider"] == "aws"
