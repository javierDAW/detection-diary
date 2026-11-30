# PEAK hunt H2 - developer or CI hosts reading an Ethereum dead drop, then a new 443 connection to a raw IP and a detached node -i

> Limits: derived from The Hacker News and Aviatrix (2026-11-26) citing Apiiro and SafeDep. Wallets, transaction hashes, the IP encoding (first bytes of the destination wallet) and the six C2 IPs are public. The Ethereum RPC provider the loader queries, HTTP request bodies and payload contents were not published. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If a poisoned repository executed on a developer workstation or CI runner, then a node or python process made HTTPS calls to a public Ethereum JSON-RPC endpoint (reading the latest transaction from wallet 0xa322E5f3D311D3080e6f0121063e9aDC2490Ef1a, 0x3b1574417524c11a7403c4b232CAcBb320CceBC6 or 0x1eEf0849EDa15d87f64e51C73C8442Cf3c8bCEF3), then within minutes opened a new outbound 443 connection to a raw IP (historically 166.88.134.75, 103.179.142.155, 103.179.143.219, 23.27.13.72, 95.135.181.151, 95.135.181.84), and a detached `node -i` process appeared with npm run build, pytest or the code editor as parent.

**ATT&CK.** T1102.001 (Web Service: Dead Drop Resolver), T1059.007 (JavaScript), T1059.006 (Python), T1195.002 (Compromise Software Supply Chain).

**Data sources.** Defender XDR `DeviceNetworkEvents` (`kql/k2_eth_rpc_lookup_then_new_ip_443.kql`), `DeviceProcessEvents` (`kql/k1_node_interactive_from_build_test_ide.kql`), Sysmon EID 1 / EID 3 (`sigma/01_*`, `sigma/02_*`), proxy logs (`sigma/03_proxy_polinrider_stage_uri.yml`), Suricata (`suricata/polinrider_c2_ethereum_deaddrop.rules`).

**Scope window.** 2026-10-01 to today, developer workstations and self-hosted CI runners first (Apiiro notes /0x/cls skips CI machines, but the loader and /0x/ls still run there).

## Execute

1. Fill `<add_known_eth_rpc_hosts>` in `kql/k2` from proxy data: list every RPC-style host contacted by node/python on non-Web3 teams.
2. Run `kql/k2`; any `known-c2-ip` row is critical, any `rpc-then-raw-ip` row is a lead.
3. Run `kql/k1` on the same hosts; a `node -i` child of `npm run build`, pytest or the editor in the same window confirms execution.
4. Independently of telemetry, decode the dead drop yourself to learn the current C2 (the operator rotates it by sending a new transaction).

```bash
# Author: Jarmi
# Decode a destination wallet into the C2 IP and check the helloipbot!! marker (published PolinRider encoding)
decode() {
  w=$(echo "$1" | tr 'A-F' 'a-f' | sed 's/^0x//')
  ip=$(printf '%d.%d.%d.%d' 0x${w:0:2} 0x${w:2:2} 0x${w:4:2} 0x${w:6:2})
  tail=$(echo "${w:16:24}" | xxd -r -p)
  echo "wallet=$1 ip=$ip marker=$tail"
}
decode 0x67B38e9b67B38E9b68656c6C6f6970626f742121   # expected 103.179.142.155 helloipbot!!
decode 0x5F87b5545F87b55468656C6C6f6970626f742121   # expected 95.135.181.84 helloipbot!!
```

5. Check live processes on suspect hosts for detached REPLs.

```bash
# Author: Jarmi
ps -eo pid,ppid,lstart,args | awk '$0 ~ /node( |.* )-i( |$)/'
```

## Expected results

- Clean: RPC traffic only from Web3 teams and wallet tooling, with no raw-IP 443 follow-up from the same interpreter.
- Suspicious: an RPC lookup from a build or test run, a new raw-IP 443 session within five minutes, and a `node -i` child that outlives the build.

## False positives

- Web3 developers whose test suites hit RPC providers and then a self-hosted node addressed by IP.
- Corporate proxies that hide the RPC host (RemoteUrl empty); widen to process-level correlation.

## Action on match

- Isolate the host or runner; capture the `node -i` process memory before killing it (payload contents are not public, so the sample matters).
- Block the decoded C2 IP at egress; add the current dead-drop decode to the blocklist pipeline (`feeds/`).
- Run H1 on every repository built on that host and H3 for persistence.

## Knowledge

EtherHiding moves the C2 address into an immutable public ledger: blocking or sinkholing the C2 does not break the loader, because the operator only needs to send a new transaction. Defenders can read the same ledger, so the dead drop is also a free early-warning feed: decode the latest transaction and block the next IP before the loader uses it.
