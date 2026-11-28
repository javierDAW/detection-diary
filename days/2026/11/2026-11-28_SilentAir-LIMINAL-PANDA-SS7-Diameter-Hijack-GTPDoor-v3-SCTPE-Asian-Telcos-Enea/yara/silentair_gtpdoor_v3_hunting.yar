/*
  Title: GTPDoor v3 (LIMINAL PANDA toolset) - hunting rules for libpcap-based ELF implants on GTP-U
  Author: Jarmi
  Date: 2026-11-28
  Reference: Enea Threat Intelligence Unit 2026-11-11 "The Enemy Within. Tracking LIMINAL PANDA and SilentAir through Mobile Networks"
             (https://www.enea.com/insights/the-enemy-within-tracking-liminal-panda-and-silentair-through-mobile-networks/)
  Confidence: low. No public sample, strings, file names or paths of GTPDoor v3 or SCTPE were published. These rules rely only on
  generic traits implied by the Enea description of GTPDoor v3: an ELF that captures traffic through libpcap (replacing the v1/v2
  raw socket), filters on the GTP-U standard port UDP/2152, and decodes a payload placed after the TEID with a XOR key; rule 2 covers
  the reported modified SGSNemu used for exfiltration tunnels. Expect false positives from legitimate GTP tooling (OpenGGSN / osmo-ggsn,
  probes, test emulators); triage hits by location (signalling and packet core nodes), owner and package provenance.
  Known MD5 hashes (medium/low confidence, not matched here, see iocs.csv): GTPDoor v3 35f0d4d0c5519a2957338e448fce53bc,
  SCTPE da35d98c9a22e8ede93595d21fe7e63e.
*/

rule GTPDoor_v3_Libpcap_GTPU_ELF_Hunting
{
    meta:
        author = "Jarmi"
        description = "Hunting rule: small ELF that imports libpcap capture functions and carries a BPF filter or literal referencing GTP-U port 2152, plus XOR-related naming; generic trait of a GTPDoor v3 style implant reading C2 from GTP-U"
        date = "2026-11-28"
        reference = "https://www.enea.com/insights/the-enemy-within-tracking-liminal-panda-and-silentair-through-mobile-networks/"
        confidence = "low"
        family = "GTPDoor"
    strings:
        $pcap1 = "pcap_open_live" ascii
        $pcap2 = "pcap_compile" ascii
        $pcap3 = "pcap_setfilter" ascii
        $pcap4 = "pcap_loop" ascii
        $pcap5 = "pcap_next_ex" ascii
        $port1 = "udp port 2152" ascii nocase
        $port2 = "udp dst port 2152" ascii nocase
        $port3 = "port 2152" ascii nocase
        $xor1 = "xor" ascii nocase
        $xor2 = "xorkey" ascii nocase
    condition:
        uint32(0) == 0x464c457f and filesize < 5MB and
        $pcap1 and $pcap2 and ($pcap3 or $pcap4 or $pcap5) and
        ($port1 or $port2 or $port3) and
        ($xor1 or $xor2)
}

rule GTPDoor_Modified_SGSNemu_Outside_Packet_Core_Hunting
{
    meta:
        author = "Jarmi"
        description = "Hunting rule: ELF built from SGSNemu (OpenGGSN GTP tunnel emulator) source; Enea reports GTPDoor v3 operators use a modified SGSNemu for exfiltration tunnels, so any copy on a signalling or non-core host deserves review"
        date = "2026-11-28"
        reference = "https://www.enea.com/insights/the-enemy-within-tracking-liminal-panda-and-silentair-through-mobile-networks/"
        confidence = "low"
        family = "GTPDoor"
    strings:
        $s1 = "sgsnemu" ascii nocase
        $s2 = "gtp_create_context_req" ascii
        $s3 = "gtp_new" ascii
        $s4 = "tun_new" ascii
        $s5 = "--createif" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 10MB and
        $s1 and ($s2 or $s3) and ($s4 or $s5)
}
