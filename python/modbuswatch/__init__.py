"""modbuswatch — passive Modbus/TCP posture monitor + LoRaWAN backhaul tier
+ EtherNet/IP and CODESYS tiers (vendored; Solarflere). Receive-only.

Package layout: parser (MBAP+PDU decode, MBW-030 framing check), state (flow
keys, learn-then-arm Modbus baseline, sweep/enum/UMAS trackers, plus the LoRa
gateway census / server / DevNonce / FCnt trackers), findings (registry +
detector engine — `feed` for Modbus, `feed_lora` for the backhaul tier),
sensor (scapy pcap/live driver, dual-stack TCP and UDP; hands EtherNet/IP and
CODESYS ports to tiers.TierSet), lora (hand-rolled Semtech GWMP + LoRaWAN
PHYPayload decoder), fingerprint (LoRaWAN device/gateway fingerprinting over
the bundled IEEE OUI snapshot oui_snapshot.dat — DevEUI / gateway vendor,
JoinEUI, DevAddr→NetID→operator, regional band, per-DevAddr behaviour), enip
(EtherNet/IP + CIP tier, MBW-200..204: device census, public peers, CIP and
PCCC writes / CPU mode changes from outside the learned engineering set,
cleartext without CIP Security), codesys (CODESYS V3 channel tier,
MBW-300..302: the PLC2SHELL CVE-2026-127148 block-overrun bound and channel
opens from unlearned hosts), tiers (registration, capture-filter clauses and
dispatch for the two new tiers), modbuswatch (standalone CLI entrypoint).

Ragnar's in-app adapters in network_diagnostics.py are do_modbus_watch (the
learn-then-arm PLC scan: Modbus plus the EtherNet/IP and CODESYS tiers, each
with its own learning window) and do_lorawan_watch (the LoRaWAN backhaul scan,
no learning window) — two separate buttons on the Modbus & LoRaWAN Watch card.
"""
