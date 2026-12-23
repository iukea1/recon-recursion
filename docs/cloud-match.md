# Cloud match

[All features](README.md)

Find systems that run at a cloud provider but in none of your accounts, and public ones in your accounts that no scan has seen.

![A staging shop that runs at AWS, but not in the exported accounts](images/ui-cloud.png)

## Use it

`./bbot.sh cloud mycorp --add` reads what your cloud accounts say you own and compares it with the scans. The kit never logs in anywhere. You run a read-only command and pipe in its output:

```bash
# AWS, one account, every region. Send all regions in one go: a new export replaces the last one.
for r in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do
  aws ec2 describe-network-interfaces --region "$r" --output json
  aws ec2 describe-addresses --region "$r" --output json
  aws elbv2 describe-load-balancers --region "$r" --output json
  aws rds describe-db-instances --region "$r" --output json
done | ./bbot.sh cloud mycorp --add
aws cloudfront list-distributions --output json | ./bbot.sh cloud mycorp --add
aws route53 list-resource-record-sets --hosted-zone-id ZONE --output json | ./bbot.sh cloud mycorp --add

# Azure, up to 1,000 resources
az graph query --first 1000 -q "resources | where type in~ ('microsoft.network/publicipaddresses','microsoft.web/sites','microsoft.cdn/profiles/afdendpoints','microsoft.cdn/profiles/endpoints','microsoft.network/trafficmanagerprofiles','microsoft.storage/storageaccounts','microsoft.app/containerapps','microsoft.sql/servers') | project id, type, location, subscriptionId, ip=properties.ipAddress, fqdn=properties.dnsSettings.fqdn, host=properties.defaultHostName, hosts=properties.hostNames, endpoint=properties.hostName, tm=properties.dnsConfig.fqdn, sql=properties.fullyQualifiedDomainName, app=properties.configuration.ingress.fqdn, blob=properties.primaryEndpoints.blob, web=properties.primaryEndpoints.web, pna=properties.publicNetworkAccess" -o json | ./bbot.sh cloud mycorp --add
az network list-service-tags --location westeurope -o json | ./bbot.sh cloud mycorp --add   # Azure's address ranges
az network dns record-set list -g GROUP -z ZONE -o json | ./bbot.sh cloud mycorp --add

# Google Cloud
gcloud asset list --organization=ORG_ID --content-type=resource --asset-types=compute.googleapis.com/Instance,compute.googleapis.com/Address,compute.googleapis.com/GlobalAddress,compute.googleapis.com/ForwardingRule,compute.googleapis.com/GlobalForwardingRule,run.googleapis.com/Service,sqladmin.googleapis.com/Instance,dns.googleapis.com/ResourceRecordSet --format=json | ./bbot.sh cloud mycorp --add

# Cloudflare
curl -s -H "Authorization: Bearer $TOKEN" "https://api.cloudflare.com/client/v4/zones/ZONE/dns_records?per_page=5000" | ./bbot.sh cloud mycorp --add
```

The output of an AWS Config aggregator query (`select-aggregate-resource-config`), which covers many accounts at once, is read too. Read-only roles are enough: `SecurityAudit` at AWS, Reader at Azure, `roles/cloudasset.viewer` at Google, and DNS Read at Cloudflare.

Only addresses, host names, types, ids, accounts and regions are kept, in `state/<target>/cloud.json`. TXT records, tags, descriptions and settings can hold secrets and are dropped at once. `--forget` deletes everything.

## What the answers mean

| Answer | Means |
|---|---|
| In your account | The address, or the name the DNS record points to, is in the export |
| Not in the accounts you exported | It runs at that provider. An account may be missing from the export, or someone else runs it for you |
| Check this DNS record | It points to a provider's host name that your export doesn't have. If nobody owns that name, someone else might claim it |
| Shared | Behind a CDN or similar, where many customers have the same address |
| Unknown | The export has no such things for that provider or region, has more pages, or is over 7 days apart from the scan. The reason is shown |
| Only in your cloud | It is public in the export, but no scan has seen it. The page also says when your scope file doesn't cover it. An export is no permission to scan |

Which provider an address belongs to comes from the lists that AWS, Google and Cloudflare publish, downloaded whole once a week. Azure's has no fixed address, so add it with the command above.

---

See also: [Confirm and tag assets](confirm-assets.md) · [Asset inventory](asset-inventory.md)
