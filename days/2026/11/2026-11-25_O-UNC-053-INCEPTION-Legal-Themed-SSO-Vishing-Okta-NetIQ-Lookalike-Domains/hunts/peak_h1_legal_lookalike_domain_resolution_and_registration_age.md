# PEAK hunt H1 - legal-themed lookalike domain resolution and registration age

> Limits: derived from Okta Threat Intelligence reporting on cluster O-UNC-053 as relayed by The Hacker News and Help Net Security (2026-11-24, ReversingLabs analysis); lure naming patterns, registrars, hosting behavior and a handful of sample lure domains are public; no IP, URL path, user agent or kit sample was published; queries not run on real telemetry. Generic, low-confidence hunting logic.

## Prepare

**Hypothesis.** If O-UNC-053 (very likely operating the INCEPTION data leak site since 2026-11-16) is targeting the organisation, then a domain impersonating the brand with a legal theme (legal-<brand>.com, legaldept-<brand>.com, law-<brand>.com, <brand>-legal.com, <brand>.legal) was registered in the last 3-20 days, moved behind Cloudflare within minutes, and was resolved or browsed by an employee while on a phone call with someone posing as legal or help desk staff.

**ATT&CK.** T1583.001 (Acquire Infrastructure: Domains), T1566.004 (Spearphishing Voice), T1598.004 (Phishing for Information: Spearphishing Voice).

**Data sources.** Defender XDR `DeviceNetworkEvents` / `DeviceEvents` DnsQueryResponse (`kql/k1_legal_pattern_lookalike_domain_resolution_and_browsing.kql`), DNS resolver logs (`sigma/01_newly_registered_legal_lookalike_domain_dns_query.yml`), web proxy (`sigma/02_proxy_access_to_legal_pattern_lookalike_domain.yml`), network sensors (`suricata/o_unc_053_legal_lookalike_dns_tls_leads.rules` sids 9155001-9155004), certificate transparency and RDAP / WHOIS, telephony call detail records.

**Scope window.** 14 days of DNS and proxy; certificate transparency monitoring continuous. Prioritise staff with access to SaaS platforms holding customer data, and the legal department itself.

## Execute

1. Proactive (before any victim): search certificate transparency for your brand combined with legal / legaldept / law and the .legal TLD.

```bash
# Author: Jarmi
BRAND="<add_own_brand>"
for q in "legal-${BRAND}" "legaldept-${BRAND}" "law-${BRAND}" "${BRAND}-legal" "${BRAND}.legal"; do
  curl -s "https://crt.sh/?q=%25${q}%25&output=json" | jq -r '.[] | [.not_before, .common_name, .issuer_name] | @tsv' | sort -u
done
```

2. For each candidate, record registration date, registrar and name servers (reporting names NiceNIC, Spaceship, Tucows and NameSilo as registrars, Cloudflare NS shortly after registration, and registrations clustering between 18:00 and 00:59 UTC).

```bash
# Author: Jarmi
whois "legal-${BRAND}.com" | grep -Ei 'creation date|registrar:|name server'
dig +short NS "legal-${BRAND}.com"; dig +short MX "legal-${BRAND}.com"; dig +short TXT "_dmarc.legal-${BRAND}.com"
```

   No MX, no DMARC and Cloudflare NS on a days-old domain fits the reported profile (the lures are used over the phone, not email).
3. Run `kql/k1` with `<add_known_target_brands>` set to your brands and key suppliers. Any `OwnBrand = true` row is priority.
4. For each internal hit, pull the user's call records (Teams Phone / PBX / mobile carrier portal) for the 30 minutes around `FirstSeen` and check for an external inbound call.
5. Pivot to H2 for every user who resolved a candidate domain.

## Expected results

- Clean: no lookalike registrations for your brand; matches limited to legitimate legal portals and the .legal TLD used by known law firms.
- Suspicious: a days-old legal-<brand> domain behind Cloudflare with no mail records, resolved by one or a few employees during or right after an external call.

## False positives

- External counsel, e-discovery and legal-hold vendor portals with legal names.
- Brand protection, threat intelligence and takedown teams resolving lookalikes on purpose.

## Action on match

- Block the domain at DNS / proxy, submit a takedown to the registrar and Cloudflare abuse, and add it to the brand watchlist.
- Treat every user who reached the page as potentially compromised: run H2 immediately (session revocation and factor review).
- Warn staff that legal or help desk callers will never ask for a password, one-time code or push approval.

## Knowledge

The lure lives on a phone call, so mail security sees nothing; the only durable pre-compromise signal is the domain itself. Certificate transparency plus registration age gives days of warning (reported lures were registered 3-20 days before victims appeared on the leak site).
