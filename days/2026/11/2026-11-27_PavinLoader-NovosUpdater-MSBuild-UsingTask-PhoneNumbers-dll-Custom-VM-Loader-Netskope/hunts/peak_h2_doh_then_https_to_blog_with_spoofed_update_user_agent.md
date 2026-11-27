# PEAK hunt H2 - DoH to a public resolver, then HTTPS to a new .blog domain with a spoofed Windows Update / BITS user agent

> Limits: derived from Netskope Threat Labs "Inside PavinLoader's New Chain" (2026-11-19); DoH resolvers, URI scheme, header names, user agents, domains and IPs are public; domains and IPs rotate (medium confidence); queries not run on real telemetry. Header and URI matching require TLS inspection.

## Prepare

**Hypothesis.** If a PavinLoader stage is running, then the MSBuild-origin process resolved its C2 through DNS-over-HTTPS (1.1.1.1, 1.0.0.2 or 45.11.45.11, `name=<domain>&type=A`), connected over HTTPS to a .blog domain within minutes, fetched `GET /<prefix>/get/<name>.js` (302) then `GET /<prefix>/file/<token16>/<name>.js`, and beaconed with `POST /<prefix>/event`, every request carrying X-Timestamp, X-Nonce, X-Signature and X-Request-Context and a Windows-Update-Agent or Microsoft BITS user agent towards a non-Microsoft host.

**ATT&CK.** T1071.004 (Application Layer Protocol: DNS), T1105 (Ingress Tool Transfer), T1140 (Deobfuscate/Decode Files or Information).

**Data sources.** Defender XDR `DeviceNetworkEvents` (`kql/k2_msbuild_doh_then_https_to_blog_domain.kql`), Sysmon EID 3 / EID 22 (`sigma/03_msbuild_doh_or_blog_domain_network_connection.yml`, `sigma/04_dns_query_pavinloader_blog_c2_domains.yml`), TLS-inspecting proxy (`sigma/05_proxy_pavinloader_c2_uri_and_spoofed_update_user_agent.yml`), network sensors (`suricata/pavinloader_c2_headers_paths.rules` sids 9195001-9195006).

**Scope window.** 14 days of endpoint network telemetry; 30 days of proxy logs for the user agent pivot.

## Execute

1. Run `kql/k2`. `AnyIoc = 1` is a confirmed hit; `AnyDohBeforeC2 = 1` on a non-developer host is high priority.
2. Proxy pivot: every request with user agent `Windows-Update-Agent/10.0.19041.4522 Client-Protocol/2.31` or `/2.47`, or `Microsoft BITS/7.8`, whose host is not a Microsoft update domain.
3. Stack proxy URIs on .blog hosts by shape: `^/[A-Za-z0-9]{5}/(get|file/[A-Za-z0-9]{16})/[^/]+\.js$` and `^/[A-Za-z0-9]{5}/event$`. Known prefixes: 5C4NX, fHJMp, 8r0rb, 7uVk3, eu7LA.
4. For each .blog host found, check registration age and hosting; the published infrastructure sat on 185.53.179.136 and on Cloudflare edge 188.114.96.3 / 188.114.97.3.

```bash
# Author: Jarmi
for d in tewiascomp.blog lourohamiv.blog dafoogrupa.blog docardebiary.blog skeegulduz.blog; do
  echo "== $d"; whois "$d" | grep -Ei 'creation date|registrar:'; dig +short A "$d"
done
```

5. If the stage download response is available in a sandbox PCAP, it is a gzip body (198503 bytes in the analysed sample) served as `application/octet-stream`; ET sid 2071865 (GrizzlyLoader) also matches the response envelope.

## Expected results

- Clean: DoH traffic originates from browsers only; Windows Update and BITS user agents only reach Microsoft or sanctioned patch-management hosts.
- Suspicious: an MSBuild-origin process talking to a public DoH resolver and then to a days-old .blog domain, with the four X-* headers on every request.

## False positives

- Browsers and some VPN clients using Cloudflare DoH (excluded by the MSBuild-origin filter in k2).
- Third-party patch management products that reuse the BITS user agent against their own servers.

## Action on match

- Block the .blog domain and resolved IPs at proxy and DNS; block DoH to public resolvers from non-browser processes where policy allows.
- Isolate the host and capture memory of the beaconing process; the beacon JSON (reason, subreason, detail, env, client_id, category) leaks the gatekeeper verdict and is worth recovering.
- Pivot to H1 (execution origin) and H3 (sandbox probing) on the same host.

## Knowledge

DoH hides the C2 lookup from the corporate resolver, but the connection to the DoH endpoint itself is visible and, from a build tool, anomalous. The user agent claims Windows Update while the host is a .blog domain: identity claims in HTTP headers are only meaningful when checked against the destination.
