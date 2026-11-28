# PEAK hunt H1 - malicious UpdateLocation / Update-Location-Request interception followed by 2FA SMS delivery

> Limits: derived from the Enea Threat Intelligence Unit report "The Enemy Within. Tracking LIMINAL PANDA and SilentAir through Mobile Networks" (2026-11-11, Key Takeaways 2026-11-12) and Risky Bulletin (2026-11-13). Enea published the message types, the traffic mix and the observation that 2FA codes followed interception; it published no global titles, point codes, Diameter realms or subscriber data. Every field name below is an assumption about the local signalling log schema. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If SilentAir targeted subscribers of this network, then an SS7 UpdateLocation (MAP) or Diameter Update-Location-Request for a home IMSI arrived from a global title or origin realm that is neither home nor a contracted roaming partner, and within minutes the subscriber's SMS (often one-time passcodes from banks, messaging apps or webmail) was routed to the new, foreign serving node. *Published:* interception via UpdateLocation / ULR is 18.30% of SilentAir traffic and 2FA codes were seen right after interception. *Inferred:* the 10-minute follow-up window and the partner-list test are our operationalisation, not Enea's.

**ATT&CK.** T1111 (Multi-Factor Authentication Interception). Supporting context: SilentAir works from inside compromised operator networks, so the origin may be a legitimate-looking partner GT; treat the partner list as necessary but not sufficient.

**Data sources.** Signalling firewall / STP / DRA logs (`kql/k1_ss7_diameter_updatelocation_from_foreign_origin_for_home_subscribers.kql`), SMSC delivery records (MT-FSM routing), HLR/HSS location-change audit, Diameter over TCP sensors (`suricata/silentair_signalling_gtpu_diameter.rules` sid 9196002). SCTP-borne Diameter and SIGTRAN are only visible through the signalling firewall or probe.

**Scope window.** 30 days; prioritise VIP and government subscriber lists (Enea: political and government VIPs, Taiwan as primary target).

## Execute

1. Run `kql/k1`. Rows with `SmsAfterUL > 0` are the primary leads; rows with `review` show foreign-origin location updates without a delivery record.
2. For each lead, pull the HLR/HSS record history: was the VLR/MME/SGSN address replaced, and did the subscriber's device keep attaching to the home network at the same time (physical impossibility check)?
3. Correlate the SMS originators delivered after the update with known A2P sender IDs for banks, messaging and identity providers.
4. Check whether the same calling GT also sent harvesting operations (SRI-SM, RestoreData, SendAuthenticationInfo / AIR) or location operations (AnyTimeInterrogation, IDR) in the 24 h before the update; Enea describes all three categories for the actor.
5. Check transaction behaviour: Enea notes SilentAir answers transactions it initiated and inserts itself into later externally initiated transactions. Look for TCAP dialogues or Diameter End-to-End IDs that complete normally from the foreign node.

## Expected results

- Clean: UpdateLocation / ULR for home IMSIs only from home nodes or partners in IR.21; foreign updates line up with real travel (preceding attach abroad, no concurrent home attach).
- Suspicious: a foreign update for a subscriber still attached at home, followed within minutes by OTP-bearing SMS delivered to the foreign MSC, then an update back to the home network.

## False positives

- New roaming agreements, hubbing and IPX providers relaying on behalf of partners, or partner GT ranges missing from the list.
- Subscribers who travel and switch on the phone abroad (no concurrent home attach, no rapid revert).

## Action on match

- Restore the subscriber's location in the HLR/HSS (cancel location to the foreign node) and block the calling GT / origin realm at the signalling firewall.
- Notify the subscriber and the identity providers whose OTPs were delivered; recommend moving to app-based or FIDO2 factors.
- Preserve raw MAP / Diameter PCAPs and firewall logs; share GT / realm with the GSMA T-ISAC and national CERT.
- Pivot to H2 (silent SMS probing of the same subscriber) and H3 (implants on the core nodes that may have relayed the traffic).

## Knowledge

SMS-based 2FA trusts the signalling plane. Whoever can write a subscriber's serving-node address into the HLR/HSS receives that subscriber's SMS. Category filtering at the signalling firewall (GSMA FS.11 / FS.19) and plausibility checks (velocity, concurrent attach) are the controls; both must also apply to traffic from partners and internal nodes, because SilentAir operates from inside compromised operators.
