# Dataset sources and distribution policy

This product includes GeoLite Data created by MaxMind, available from [MaxMind](https://www.maxmind.com/).

The [MIT license](LICENSE) applies to builder software. Each input and its derivatives remain subject to the applicable data terms. The manifest records the source, input digest, scope and a stable identifier in the v1 `authorization` field. The builder supplies that identifier. It describes the source policy and does not convey a grant or store an operator approval number.

## MaxMind

The builder requires GeoLite2 Country, City and ASN. It acquires the official editions by HTTPS using the operator's MaxMind account, verifies the provider-supplied SHA-256 for each archive and keeps the three MMDBs byte-for-byte. The ISP MMDB and ASN catalogue use the ASN edition. [Download and update databases](https://support.maxmind.com/knowledge-base/articles/download-and-update-maxmind-databases)

The [GeoLite EULA](https://www.maxmind.com/en/geolite/eula), including Sections 3 and 6, governs GeoLite2. It permits qualifying internal use and incorporates [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) for copyrightable elements, subject to the EULA. Third-party disclosure outside the express Creative Commons permission requires prior written consent. Permitted disclosure carries downstream duties under the EULA, including protections and limits on use, and the applicable attribution, notices and ShareAlike terms. Keep the MaxMind attribution with the files, identify the derived files, and meet any applicable downstream conditions. MaxMind restricts use to identify a specific household, individual or street address, and restricts use for FCRA purposes.

Use the public profile only if the applicable grant covers redistribution of the three original databases and the two derived datasets to the intended recipients through GitHub Releases, including any required means of imposing downstream terms. A public release can be downloaded anonymously. If the existing terms cover that distribution, use their grant without entering a separate reference. Otherwise obtain the required consent or a [commercial redistribution agreement](https://www.maxmind.com/en/commercial-geolite-license-agreement) that covers the delivery, or leave public publication disabled. `GEOIP_PUBLICATION_ENABLED=true` is the operator's instruction to publish under applicable terms. GitHub settings and successful validation do not establish the legal basis.

GeoLite2 terms require destruction of superseded copies within 30 days of the upstream update and destruction on termination. The release cutoff uses 30 days from the oldest included build date as a conservative bound. Follow any shorter applicable cutoff and the obligations for working copies, recipients, backups, and derivatives. See [release settings and retention](README.md#github-actions).

## Supplementary sources

Only APNIC and AFRINIC delegated statistics are fetched automatically for internal builds. Their conditions permit download and use with provider liability disclaimers. The builder uses the ASN registration country only. It excludes all supplementary sources from the public profile. Missing or invalid optional snapshots are skipped with a warning and the ASN-based ISP fallback remains available.

For permitted offline use of any additional source, supply its listed files in `enrichment/` and select `--local-enrichment` as the last argument to `build`. Follow the source's permitted purpose, handling and attribution terms. This mode declares internal scope for all included datasets. No supplementary credentials are used.

| Source | Recurring internal acquisition | Local input and conditions |
| --- | --- | --- |
| APNIC delegated statistics | [Automatic HTTPS download](https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest) | `delegated-apnic.txt`. [APNIC conditions of use](https://ftp.apnic.net/stats/apnic/README-EXTENDED.TXT) allow download and use with a liability disclaimer. Public release of these derived rows has not been established. |
| AFRINIC delegated statistics | [Automatic HTTPS download](https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest) | `delegated-afrinic.txt`. [AFRINIC conditions of use](https://ftp.afrinic.net/stats/afrinic/README-EXTENDED.txt) allow download and use with a liability disclaimer. Public release of these derived rows has not been established. |
| RIPE NCC AS names | Disabled | `ripe-asnames.txt`. [Bulk ASN names](https://ftp.ripe.net/ripe/asnames/) are compiled from multiple sources. Rights for recurring extraction and redistribution of this feed have not been established. |
| RIPE NCC delegated statistics | Disabled | `delegated-ripencc.txt`. The [distribution directory](https://ftp.ripe.net/pub/stats/ripencc/) gives access to the data. Applicable reuse terms for this export have not been established. |
| ARIN delegated statistics | Disabled | `delegated-arin.txt`. The [distribution directory](https://ftp.arin.net/pub/stats/arin/) gives access to the data. Applicable reuse terms for this export have not been established. |
| LACNIC delegated statistics | Disabled | `delegated-lacnic.txt`. The [distribution directory](https://ftp.lacnic.net/pub/stats/lacnic/) gives access to the data. Applicable reuse terms for this export have not been established. |
| PeeringDB | Disabled | `peeringdb-net.json`. The [PeeringDB AUP](https://www.peeringdb.com/aup) restricts bulk download, reproduction, storage and transmission. Obtain the applicable permission for the intended use. |
| RIPE WHOIS | Disabled | `ripe-aut-num.gz` and `ripe-organisation.gz`. The [RIPE Database terms](https://docs.db.ripe.net/HTML-Terms-And-Conditions/) limit substantial extraction and reuse. |
| APNIC WHOIS | Disabled | `apnic-aut-num.gz` and `apnic-organisation.gz`. The [APNIC bulk Whois terms](https://www.apnic.net/manage-ip/using-whois/bulk-access/copyright/) limit eligible purposes and bulk transfer. |
| AFRINIC WHOIS | Disabled | `afrinic-whois.gz`. [AFRINIC bulk WHOIS terms](https://afrinic.net/ast/afrinic-bulk-whois-request-form-2020.pdf) require approved access and restrict redistribution. |
| Verified ISP input | Local only | `verified-isp.json`. Use trusted evidence covering canonical CIDR `prefix` and `isp` labels in an array. The builder intersects overlays with GeoLite2 ASN coverage and requires every supplied overlay prefix to intersect it. |

The [RIR exchange format](https://www.apnic.net/about-apnic/corporate-documents/documents/resource-guidelines/rir-statistics-exchange-format/) defines registration metadata. Registration country describes the allocation record. The RIPE NCC, ARIN, APNIC, LACNIC and AFRINIC order resolves ties across delegated registries. Domains use the PeeringDB website, then RIPE, APNIC and AFRINIC WHOIS. WHOIS can derive a domain from an ASN or organization contact and suppresses common personal email providers. The catalogue includes no email addresses. Same-priority conflicts invalidate the optional source. PeeringDB categories describe ASNs, and the catalogue has no prefix-level proxy, hosting or VPN verdicts.
