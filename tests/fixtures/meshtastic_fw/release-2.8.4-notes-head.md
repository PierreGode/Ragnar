> [!WARNING]
> **New US nodes now default to the LongTurbo preset, not LongFast.** This applies only when US is picked as the node's first region on the device screen. Nodes upgraded from 2.7, and regions set from the phone apps or the CLI, keep their current preset. LongTurbo and LongFast nodes cannot hear each other. To join an existing LongFast mesh, switch the preset back to LongFast. (#11637)

> [!CAUTION]
> **This is the first Beta of 2.8, and upgrading from 2.7 changes how your node identifies itself and what it shares.** Back up your [keys](https://meshtastic.org/docs/configuration/radio/security/#security-keys---backup-and-restore) and export your configuration before updating.
> - **Your node gets a new node number (ID).** IDs now come from the node's public key, not its hardware MAC address. Other nodes see a new node with the same name, so anyone who favorited or ignored your node will need to do it again. Your keys don't change, so admin keys still work.
> - **Position and telemetry broadcasts are switched off on upgrade.** Position sharing is turned off on public (default-key) channels, and device, environment, air-quality, power and health telemetry broadcasts are turned off. Channels with a private key keep their settings. To share again, re-enable these in the apps.
> - **Long names are limited to 25 bytes.** Longer names are shortened.
> - **STM32WL boards** (Wio-E5, RAK3172 and similar): the filesystem layout has changed. Expect to set the node up again after updating.

> [!IMPORTANT]
> If the node bootloops or keeps crashing after the update, do a full erase and flash. Export your configuration first if you want to keep it.

> Re-release of 2.8.4. Since 2.8.4.518d1da it adds more security hardening (web server file handling, nRF52 encryption of long packets, MQTT downlink, first-contact key verification, and a NextHopRouter use-after-free) and two LR11x0 receive fixes. 2.8.4.518d1da added the LilyGO T-Echo Card to the release builds and fixed Meshnology W15 and Wio Tracker L1 Pro 1W radio settings, very low Tx power settings, and the meshtasticd SDL build.
>
> **First-contact key verification needs this version on both nodes.** If the other node runs older firmware, the attempt times out. Verification between nodes that already hold each other's keys is unchanged. (#12851)

## ⚠️ What changes in 2.8

Read these before you update from 2.7.

- **New node numbers** derived from the public key, as above.
- **Packet signing with XEdDSA.** In Compatible mode (the default) nodes don't sign packets. Strict mode requires signatures, with some exemptions. Explicit ACKs carry a proof (`ack_proof`). (#10478, #12191, #11877)
- **Position and telemetry are opt-in.** Precise position is no longer allowed on public channels; use a private channel for that. (#10929, #10665)
- **New LoRa regions and presets.**
  - Amateur-radio bands: 2 m, 1.25 m and 70 cm.
  - New EU regions: EU_866 (Lite presets) and EU_N_868 (Narrow presets).
  - New presets: Lite, Narrow, Tiny and MediumTurbo.
  - UA_868 has been removed, and nodes set to it move to EU_868.
  - Licensed (ham) mode refuses key verification and won't relay to or from unlicensed nodes.
- **Redesigned NodeDB storage and a Traffic Management module.** It handles duplicate removal, rate limits and the next-hop cache. (#9358, #10705)
- **MQTT gateways uplink PKI direct messages** that they relay but cannot decrypt. These messages stay end-to-end encrypted. (#12110)
- **FEM LNA defaults to AUTO** on fresh installs and factory resets for boards with a switchable LNA. Existing ENABLED/DISABLED settings are kept. (#12380)

The 2.8 Alpha notes cover the series in full: [2.8.1](https://github.com/meshtastic/firmware/releases/tag/v2.8.1.8e6a88d), [2.8.2](https://github.com/meshtastic/firmware/releases/tag/v2.8.2.d5f1619), [2.8.3](https://github.com/meshtastic/firmware/releases/tag/v2.8.3.65961e2). 2.8.0 and the first 2.8.2 build were revoked; don't install them.

## 🌟 Highlights since 2.8.3

### 🔐 Security hardening
- **Admin**:
