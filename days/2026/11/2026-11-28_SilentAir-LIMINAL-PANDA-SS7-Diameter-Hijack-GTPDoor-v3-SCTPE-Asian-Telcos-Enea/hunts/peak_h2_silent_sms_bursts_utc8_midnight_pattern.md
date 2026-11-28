# PEAK hunt H2 - silent SMS (MO-FSM) bursts to an interim SMSC with a UTC+8 midnight pattern

> Limits: derived from the Enea Threat Intelligence Unit report "The Enemy Within. Tracking LIMINAL PANDA and SilentAir through Mobile Networks" (2026-11-11). Published: silent SMS sent as MO-FSM to an interim SMSC (usually South-East Asian, sometimes Taiwanese), in bursts, daytime for SE Asian targets and night-time / around midnight UTC+8 for Taiwanese targets, with generic English motivational or promotional text; non-silent activity follows a UTC+8 working day from about 09:00 with almost none at weekends or China holidays. Not published: SMSC addresses, sender numbers, text samples, TP-PID values or burst sizes. Thresholds below are inferred starting points. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If SilentAir probed subscribers of this network, then bursts of MO-ForwardSM carrying silent (type-0) or low-content English text were routed to a non-home interim SMSC, clustered in the 22:00-02:00 UTC+8 band for Taiwanese targets or daytime UTC+8 for SE Asian targets, and the same SMSC or sender targeted a small set of subscribers repeatedly.

**ATT&CK.** T1111 (Multi-Factor Authentication Interception) as the downstream objective; silent SMS is the reconnaissance step that confirms the target is reachable and reveals its serving node. Mobile-network reconnaissance has no exact Enterprise technique; note it in the case file rather than force-fitting an ID.

**Data sources.** Signalling firewall / STP logs with SMS category and TP-PID / TP-DCS fields (`kql/k2_silent_sms_mo_fsm_bursts_to_interim_smsc_by_hour_utc8.kql`), SMS home-routing / SMS firewall logs, SMSC CDRs.

**Scope window.** 30 days, so weekday vs weekend and holiday contrast is visible.

## Execute

1. Run `kql/k2`. Sort by `Priority`; `MidnightBand = true` with `SilentMsgs > 0` from external origins matches the Taiwanese-target pattern; `SingleSender = true` matches a focused campaign.
2. Build a heat map of message count by `HourUtc8` and weekday for each interim SMSC. An actor-driven pattern shows the published working-day rhythm for non-silent operations and near-silence at weekends.
3. Sample message bodies (with legal approval): generic English motivational or promotional text with no call to action fits the description; A2P marketing usually carries a brand, link or opt-out.
4. Join the targeted MSISDNs to H1 output: a silent SMS burst preceding a foreign UpdateLocation for the same subscriber is a strong combined lead.
5. Compare against the VIP / government subscriber list.

## Expected results

- Clean: type-0 SMS only from the home network's own location or device-management systems; foreign MO-FSM volume follows retail SMS patterns.
- Suspicious: repeated small bursts from one interim SMSC to a handful of subscribers at around midnight UTC+8, with bland English text, on working days.

## False positives

- Home-operator network pings, OTA/SIM provisioning, emergency and device-management services.
- A2P aggregators in South-East Asia sending marketing traffic overnight.

## Action on match

- Block the interim SMSC / calling GT for MO-FSM at the SMS firewall and enable home routing for MT-SMS if not already active.
- Flag the targeted subscribers for H1 monitoring and inform the customer security team (VIP protection).
- Preserve signalling captures and share SMSC GTs with the GSMA T-ISAC.

## Knowledge

A silent SMS displays nothing on the handset but still forces the network to page the device and reveal where it is served. Timing is attribution evidence: a sender's working hours leak through operational traffic, which is why Enea's UTC+8 rhythm (with low-confidence China-nexus alignment) is a useful pivot but not proof.
