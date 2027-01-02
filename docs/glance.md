# Glance: the phone's widgets and background check

`GET /api/glance` is a small summary of the unit for the iPhone app's widgets,
its Control Center controls and its background check (Ragnarmobile
`docs/widgets.md`). It holds what fits on a widget: the unit's name and status,
its counters, the newest alerts, what is wrong with the unit itself, and the
LoRa node. One answer is about 1–3 KB.

The widgets run outside the app and cannot use the app's login, whose session
ends after 24 hours. So the app asks the unit once for a **glance token**, which
opens `GET /api/glance` and nothing else.

## The answer

```json
{
  "v": 1, "ts": 1767312000.0,
  "unit":   {"name": "Yrsa Wolfsbane", "status": "IDLE", "says": "…", "level": 12,
             "automation": true, "network": "home"},
  "stats":  {"hosts": 25, "ports": 44, "vulns": 966, "creds": 3, "files": 292},
  "alerts": {"total": 85, "critical": 0, "high": 0, "medium": 2, "worst": "medium",
             "newest_ts": 1767311900.0,
             "recent": [{"key": "…", "ts": 1767311900.0, "severity": "medium",
                         "title": "…", "where": "192.168.1.20", "source": "ARP Guard"}]},
  "warnings": [{"code": "power", "severity": "medium", "text": "Under-voltage since boot"}],
  "mesh":   {"running": true, "wanted": true, "name": "Ragnar Cyber Viking", "short": "RCV",
             "battery": 101, "channel_util": 4.1, "nodes": 249, "heard_1h": 12,
             "last_heard": 1767311990.0,
             "messages": [{"id": 123, "ts": 1767311950.0, "from": "!a1b2c3d4",
                           "from_name": "Hilltop", "text": "…", "conv": "ch:0", "dm": false}]},
  "drive":  {"running": false, "wifi": 0, "bluetooth": 0}
}
```

- **alerts**: Watchtower's counts by severity, and its newest 6 alerts of
  medium or worse, newest first.
- **warnings**: what is wrong with the unit, worst first. Power (the power
  budget's warning or critical headline), the disk at 90 % or more (high at
  97 %), memory at 92 % or more, the CPU at 75 °C or more (high at 82 °C), the
  LoRa node's battery under 20 %, and a LoRa node that should be connected but
  is not.
- **mesh**: only when a node is connected or set to connect. `battery` 101
  means the node runs on external power. `messages` are the newest 30 text
  messages the node received over the air in the last 48 hours (none this unit
  sent, no reactions). `conv` is the app's conversation key (`ch:<index>` or
  `dm:<node id>`), so the phone can count unread messages without the app
  running.
- **drive**: only when wardriving is enabled.

A section whose source fails is left out; the rest still comes back.

## Glance tokens

| Call | Needs | Does |
|---|---|---|
| `POST /api/glance/token` `{"label": "iPhone widgets"}` | a login (or no login set up) | returns `{"success": true, "id": "…", "token": "…"}`; the token is shown only here |
| `GET /api/glance/tokens` | a login | lists the tokens: id, label, created, last used |
| `POST /api/glance/token/revoke` `{"id": "…"}` | a login | the token stops working at once |
| `GET /api/glance` | a login, or the header `X-Ragnar-Glance: <token>` | the answer above |

- A token opens `GET /api/glance` only. With it, every other route still
  answers 401.
- Only each token's SHA-256 is kept, in `data/glance_tokens.json` (mode 0600).
  Tokens are compared in constant time.
- At most 10 tokens; a new one past that drops the oldest.
- "Last used" is noted at most every 10 minutes, so a widget's reads do not
  write to the SD card each time.

The iPhone app asks for one token per unit, the first time it connects, and
hands it to its widgets through the phone's keychain.
