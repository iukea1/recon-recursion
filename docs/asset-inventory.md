# Asset inventory

[All features](README.md)

Browse everything a scan found as screenshots, with addresses, ports and software.

![A wall of website screenshots with scores and technologies](images/ui-assets.png)

## Use it

Open **Assets**. Filter for exposed, new or unused systems, or search for a host, a tag or software. Open one to see its exposures and how it was found. **Report** has the whole list as `assets.csv`.

## Could be shut down

`retire.py` suggests names and sites that seem unused: parked, pointing nowhere, showing a default page, broken, or abandoned. Each suggestion needs evidence that lasted over several scans or weeks. Your main names and anything that looks like an API or a mail service are left out.

---

See also: [Confirm and tag assets](confirm-assets.md) · [Cloud match](cloud-match.md) · [Changes between scans](changes.md)
