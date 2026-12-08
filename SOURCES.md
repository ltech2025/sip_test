# Dataset sources and authorization

This product includes GeoLite data created by MaxMind, available from [MaxMind](https://www.maxmind.com/).

The [MIT license](LICENSE) covers builder source code. The inputs and derived exports carry the data licences applicable to each source. The builder records operator authorization references and the inventory digest of each enabled supplement. Keep evidence of receipt, authorized purpose, derivation, recipients, attribution and retention with the operator records.

## MaxMind

Obtain GeoLite2 Country, City and ASN under the [GeoLite EULA](https://www.maxmind.com/en/geolite/eula) and [official acquisition guidance](https://dev.maxmind.com/geoip/updating-databases/). An operator using their own account can build an internal export if their terms authorize the processing. Include attribution, preserve notices and qualify the scope of any derived files. The EULA incorporates CC BY-SA 4.0 and restricts third-party disclosure outside its applicable grant. Confirm the exact disclosure, recipient obligations and, where required, written consent or commercial redistribution licence before supplying customers or a public release. The [commercial GeoLite licence](https://www.maxmind.com/en/commercial-geolite-license-agreement) is a separate option whose grant must cover the proposed product and distribution channel. The EULA requires retirement of superseded GeoLite versions within 30 days of an upstream update and destruction on licence termination. Review the obligation for working copies, derived datasets, exports, recipients and backups. The release workflow's conservative deadline starts from the oldest included build date. Use the earlier applicable limit if any dataset or agreement imposes one. [Release retention controls](README.md#github-actions)

## Supplementary feeds

Every feed starts disabled. A successful public retrieval does not establish permission to mirror, derive or distribute data. A permitted internal build can omit an unresolved feed and use GeoLite2 AS Organization for the functional ISP label.

| Configuration ID | Input in `enrichment/` | Source and qualification |
| --- | --- | --- |
| `ripe_asnames` | `ripe-asnames.txt` | [RIPE AS names index](https://ftp.ripe.net/ripe/asnames/). Confirm rights for the specific bulk file before derivation or distribution. [RIPE Database conditions](https://docs.db.ripe.net/HTML-Terms-And-Conditions/) restrict substantial reuse without permission. |
| `ripe_delegated` | `delegated-ripencc.txt` | [RIPE NCC delegated statistics](https://ftp.ripe.net/pub/stats/ripencc/). Confirm the reuse rights for this feed and scope. |
| `arin_delegated` | `delegated-arin.txt` | [ARIN delegated statistics](https://ftp.arin.net/pub/stats/arin/). Confirm the reuse rights for this feed and scope. |
| `apnic_delegated` | `delegated-apnic.txt` | [APNIC delegated statistics](https://ftp.apnic.net/stats/apnic/). Confirm the reuse rights for this feed and scope. |
| `lacnic_delegated` | `delegated-lacnic.txt` | [LACNIC delegated statistics](https://ftp.lacnic.net/pub/stats/lacnic/). Confirm the reuse rights for this feed and scope. |
| `afrinic_delegated` | `delegated-afrinic.txt` | [AFRINIC delegated statistics](https://ftp.afrinic.net/pub/stats/afrinic/). Confirm the reuse rights for this feed and scope. |
| `peeringdb` | `peeringdb-net.json` | Use a separately authorized local `net` response or snapshot. The [PeeringDB AUP](https://www.peeringdb.com/aup) limits bulk access, reproduction, storage and transmission without applicable authorization. |
| `ripe_whois` | `ripe-aut-num.gz`, `ripe-organisation.gz` | Supply authorized local RPSL snapshots. Substantial bulk reuse or redistribution requires permission under the [RIPE Database terms](https://docs.db.ripe.net/HTML-Terms-And-Conditions/). |
| `apnic_whois` | `apnic-aut-num.gz`, `apnic-organisation.gz` | Supply authorized local RPSL snapshots. [APNIC bulk Whois terms](https://www.apnic.net/manage-ip/using-whois/bulk-access/copyright/) constrain eligible purposes and restrict transfer of bulk data without approval. |
| `afrinic_whois` | `afrinic-whois.gz` | Supply an authorized local RPSL snapshot. The [AFRINIC terms](https://www.afrinic.net/whois-terms.html) require approved bulk access and its [bulk WHOIS FAQ](https://web10.mba.afrinic.net/support/whois/bulk) prohibits redistribution of the bulk data. Confirm permission for the specific derived fields before sharing them. |
| `verified_isp` | `verified-isp.json` | Supply trusted local evidence as an array of entries with a canonical CIDR `prefix` and `isp` label. Include a reference to the permit and evidence under the operator's control. The builder intersects overlays with GeoLite2 ASN coverage. |

The [RIR exchange format](https://www.apnic.net/about-apnic/corporate-documents/documents/resource-guidelines/rir-statistics-exchange-format/) defines registration metadata. Registration country is distinct from IP geolocation. Ties across delegated registries use RIPE NCC, ARIN, APNIC, LACNIC, then AFRINIC. Domains use PeeringDB website, then RIPE, APNIC and AFRINIC WHOIS in that order. WHOIS can derive a domain from an AS or organization contact and suppresses common personal email providers. The export contains no email addresses. Same-priority conflicting mappings fail validation. The catalogue reports PeeringDB ASN categories as descriptive data and never reports prefix-level proxy, hosting or VPN verdicts.

Start with [geoip-sources.example.json](geoip-sources.example.json). An enabled source has `authorization` set to an opaque reference such as an internal approval ID and `distribution` set to `internal`, `customers` or `public`. Record the scope separately for GeoLite2 under `geolite`. Without a GeoLite2 grant, the exporter declares only internal scope. An enabled missing source fails the build. The authorization source files and input data are supplied independently, and may have expiry and handling rules beyond the export schema.
