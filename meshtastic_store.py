#!/usr/bin/env python3
"""
meshtastic_store.py - what Ragnar keeps of the Meshtastic mesh its node hears.

The node itself keeps almost nothing: no message history, no telemetry history,
and its node database forgets positions and batteries over time. The phone
apps keep that on the phone, so every phone has its own, partial history. Here
Ragnar keeps it on the unit instead, for every phone and every visit:

  * text messages, sent and received, with replies, reactions and whether a
    sent one was delivered (from the node's routing replies);
  * each node's telemetry over time (battery, voltage, channel use, and the
    environment sensors), for charts;
  * each node's positions over time, for its track on the map;
  * waypoints, and who each node hears (neighbor info).

Pure: it is fed the packet dicts the meshtastic library publishes and needs
neither the library nor a radio, so the tests drive it directly. One JSON
file, written at most every SAVE_EVERY seconds and on stop.
"""

import json
import os
import threading
import time

MAX_MESSAGES = 1000         # text messages kept, all conversations together
MAX_TELEMETRY = 300         # telemetry points per node
MAX_POSITIONS = 200         # positions per node
MAX_HISTORY_NODES = 300     # nodes with telemetry / position history
MAX_WAYPOINTS = 200
MAX_ROUTES = 300            # last traceroute per node
SAVE_EVERY = 15.0
MIN_TRACK_METRES = 15       # a position this close to the last one is not a new point

BROADCAST = "^all"
_BROADCAST_ALIASES = {None, "", "^all", "!ffffffff", 0xFFFFFFFF, "4294967295", 4294967295}

# Routing error reasons that mean "it went out but nobody confirmed" rather
# than "it could not be sent". Everything else not NONE is a failure.
_SOFT_ERRORS = set()


def node_id(v):
    """'!0a1b2c3d' for a node number or id; '^all' for broadcast; None if unknown."""
    if v in _BROADCAST_ALIASES:
        return BROADCAST if v is not None and v != "" else None
    if isinstance(v, str):
        if v.startswith("!") or v == BROADCAST:
            return v
        try:
            v = int(v)
        except ValueError:
            return v
    try:
        return "!%08x" % (int(v) & 0xFFFFFFFF)
    except (TypeError, ValueError):
        return None


def is_broadcast(v):
    return v in _BROADCAST_ALIASES or node_id(v) == BROADCAST


def hops_of(packet):
    """How many hops a packet took, when the sender's firmware says (2.3+)."""
    start, left = packet.get("hopStart"), packet.get("hopLimit", 0)
    if isinstance(start, int) and start > 0 and isinstance(left, int) and 0 <= left <= start:
        return start - left
    return None


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _metres(lat1, lon1, lat2, lon2):
    import math
    k = 111320.0
    dx = (lon2 - lon1) * k * math.cos(math.radians((lat1 + lat2) / 2))
    return math.hypot(dx, (lat2 - lat1) * k)


def position_of(p):
    """{lat, lon, alt, ...} from a decoded position dict, or None without a fix."""
    if not isinstance(p, dict):
        return None
    lat, lon = p.get("latitude"), p.get("longitude")
    if lat is None and isinstance(p.get("latitudeI"), (int, float)):
        lat = p["latitudeI"] / 1e7
    if lon is None and isinstance(p.get("longitudeI"), (int, float)):
        lon = p["longitudeI"] / 1e7
    if not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)):
        return None
    if (lat == 0 and lon == 0) or not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    out = {"lat": round(float(lat), 7), "lon": round(float(lon), 7)}
    for src, dst in (("altitude", "alt"), ("satsInView", "sats"), ("groundSpeed", "speed"),
                     ("groundTrack", "heading"), ("precisionBits", "precision")):
        if _num(p.get(src)) is not None:
            out[dst] = p[src]
    if isinstance(out.get("heading"), (int, float)):
        out["heading"] = round(out["heading"] / 1e5, 1)   # 1e-5 degrees on the wire
    return out


# Telemetry fields kept per node, by the name the app charts them under.
_DEVICE = (("batteryLevel", "battery"), ("voltage", "voltage"),
           ("channelUtilization", "ch_util"), ("airUtilTx", "air_util"),
           ("uptimeSeconds", "uptime"))
_ENV = (("temperature", "temp"), ("relativeHumidity", "humidity"),
        ("barometricPressure", "pressure"), ("gasResistance", "gas"), ("iaq", "iaq"),
        ("lux", "lux"), ("windSpeed", "wind_speed"), ("windDirection", "wind_dir"),
        ("rainfall1h", "rain_1h"), ("soilMoisture", "soil_moisture"),
        ("soilTemperature", "soil_temp"), ("radiation", "radiation"))
_POWER = (("ch1Voltage", "ch1_v"), ("ch1Current", "ch1_ma"), ("ch2Voltage", "ch2_v"),
          ("ch2Current", "ch2_ma"), ("ch3Voltage", "ch3_v"), ("ch3Current", "ch3_ma"))
_AIR = (("pm10Standard", "pm10"), ("pm25Standard", "pm25"), ("pm100Standard", "pm100"),
        ("co2", "co2"))


def telemetry_point(t):
    """The values worth charting from a decoded telemetry dict, or None."""
    if not isinstance(t, dict):
        return None
    out = {}
    for block, fields in (("deviceMetrics", _DEVICE), ("environmentMetrics", _ENV),
                          ("powerMetrics", _POWER), ("airQualityMetrics", _AIR)):
        b = t.get(block)
        if isinstance(b, dict):
            for src, dst in fields:
                v = _num(b.get(src))
                if v is not None:
                    out[dst] = round(v, 3) if isinstance(v, float) else v
    return out or None


class MeshStore:
    def __init__(self, path=None, clock=time.time):
        self.path = path
        self._clock = clock
        self._lock = threading.Lock()
        self._dirty = False
        self._saved_at = 0.0
        self.messages = []       # oldest first
        self.telemetry = {}      # node id -> [{ts, ...}]
        self.positions = {}      # node id -> [{ts, lat, lon, ...}]
        self.waypoints = {}      # waypoint id (str) -> {...}
        self.neighbors = {}      # node id -> {ts, neighbors: [{id, snr}]}
        self.routes = {}         # node id -> its last traceroute (as get_traceroute)
        self.loaded = False

    # ---- persistence --------------------------------------------------
    def load(self):
        self.loaded = True
        if not self.path or not os.path.exists(self.path):
            return False
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return False
        with self._lock:
            self.messages = [m for m in data.get("messages") or [] if isinstance(m, dict)][-MAX_MESSAGES:]
            # A message still "sending" when Ragnar stopped will never hear back.
            for m in self.messages:
                if m.get("status") == "sending":
                    m["status"] = "unknown"
            self.telemetry = {k: v for k, v in (data.get("telemetry") or {}).items() if isinstance(v, list)}
            self.positions = {k: v for k, v in (data.get("positions") or {}).items() if isinstance(v, list)}
            self.waypoints = {k: v for k, v in (data.get("waypoints") or {}).items() if isinstance(v, dict)}
            self.neighbors = {k: v for k, v in (data.get("neighbors") or {}).items() if isinstance(v, dict)}
            self.routes = {k: v for k, v in (data.get("routes") or {}).items()
                           if isinstance(v, dict) and isinstance(v.get("route"), list)}
        return True

    def save(self, force=False):
        """Write the file when something changed and SAVE_EVERY has passed."""
        if not self.path:
            return False
        now = self._clock()
        with self._lock:
            if not self._dirty or (not force and now - self._saved_at < SAVE_EVERY):
                return False
            data = {"version": 1, "messages": self.messages, "telemetry": self.telemetry,
                    "positions": self.positions, "waypoints": self.waypoints,
                    "neighbors": self.neighbors, "routes": self.routes}
            text = json.dumps(data, separators=(",", ":"), default=str)
            self._dirty = False
            self._saved_at = now
        try:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.replace(tmp, self.path)
            return True
        except OSError:
            with self._lock:
                self._dirty = True
            return False

    def clear(self, what="all"):
        with self._lock:
            if what in ("all", "messages"):
                self.messages = []
            if what in ("all", "history"):
                self.telemetry, self.positions, self.neighbors, self.routes = {}, {}, {}, {}
            if what in ("all", "waypoints"):
                self.waypoints = {}
            self._dirty = True

    # ---- messages -------------------------------------------------------
    def add_text(self, packet, heard=None):
        """A received TEXT_MESSAGE_APP packet -> the stored record (or None)."""
        dec = packet.get("decoded") or {}
        text = dec.get("text")
        if text is None and isinstance(dec.get("payload"), (bytes, bytearray)):
            text = bytes(dec["payload"]).decode("utf-8", "replace")
        if text is None:
            return None
        pid = packet.get("id")
        rec = {"id": pid if isinstance(pid, int) else None,
               "from": node_id(packet.get("fromId") or packet.get("from")),
               "to": node_id(packet.get("toId") or packet.get("to")) or BROADCAST,
               "channel": int(packet.get("channel") or 0),
               "text": text,
               "ts": heard if heard is not None else self._clock(),
               "rx_time": packet.get("rxTime"),
               "snr": packet.get("rxSnr"), "rssi": packet.get("rxRssi"),
               "hops": hops_of(packet),
               "src": "serial"}
        if dec.get("replyId"):
            rec["reply_id"] = dec["replyId"]
        if dec.get("emoji"):
            rec["emoji"] = True
        if packet.get("pkiEncrypted"):
            rec["pki"] = True
        if packet.get("viaMqtt"):
            rec["via_mqtt"] = True
        with self._lock:
            # The node can hand the same packet over twice (a reconnect replays
            # its queue): one record per sender and packet id.
            if rec["id"] is not None:
                for m in reversed(self.messages[-200:]):
                    if m.get("id") == rec["id"] and m.get("from") == rec["from"]:
                        return None
            self._append(rec)
        return rec

    def add_outbound(self, pid, text, to=None, channel=0, reply_id=None, emoji=False, me=None):
        rec = {"id": pid if isinstance(pid, int) else None, "from": me or "you",
               "to": node_id(to) if not is_broadcast(to) else BROADCAST,
               "channel": int(channel or 0), "text": text, "ts": self._clock(),
               "src": "tx", "via": "serial", "outbound": True,
               "status": "sending" if isinstance(pid, int) else "unknown"}
        if reply_id:
            rec["reply_id"] = int(reply_id)
        if emoji:
            rec["emoji"] = True
        with self._lock:
            self._append(rec)
        return rec

    def add_mqtt_outbound(self, text, to=None, channel=0, me=None):
        rec = {"id": None, "from": me or "you", "to": node_id(to) if not is_broadcast(to) else BROADCAST,
               "channel": int(channel or 0), "text": text, "ts": self._clock(),
               "src": "tx", "via": "mqtt", "outbound": True, "status": "unknown"}
        with self._lock:
            self._append(rec)
        return rec

    def _append(self, rec):
        self.messages.append(rec)
        if len(self.messages) > MAX_MESSAGES:
            self.messages = self.messages[-MAX_MESSAGES:]
        self._dirty = True

    def mark_routing(self, packet, my_num=None):
        """A ROUTING_APP reply about one of our packets: delivered, sent or failed.

        The node sends one for every packet we asked an ack for. From the
        recipient itself it means delivered; from our own node with no error
        it means another node was heard passing it on (Meshtastic's implicit
        ack): it left, but nobody confirmed it arrived. Returns the record."""
        dec = packet.get("decoded") or {}
        req = dec.get("requestId")
        if not isinstance(req, int):
            return None
        routing = dec.get("routing") or {}
        reason = routing.get("errorReason") or "NONE"
        frm = packet.get("from")
        frm_id = node_id(packet.get("fromId") or frm)
        with self._lock:
            for m in reversed(self.messages):
                if not m.get("outbound") or m.get("id") != req:
                    continue
                if reason == "NONE":
                    to = m.get("to")
                    if to and to != BROADCAST and frm_id == to:
                        m["status"] = "delivered"
                    elif m.get("status") != "delivered":
                        # Broadcasts are never confirmed by a recipient: heard
                        # passed on is as good as it gets.
                        m["status"] = "sent"
                    m.pop("error", None)
                else:
                    if m.get("status") != "delivered":
                        m["status"] = "failed"
                        m["error"] = reason
                m["status_ts"] = self._clock()
                self._dirty = True
                return dict(m)
        return None

    def message_list(self, since=None, limit=None):
        with self._lock:
            out = [dict(m) for m in self.messages if since is None or (m.get("ts") or 0) > since]
        return out[-limit:] if limit else out

    def forget_conversation(self, peer=None, channel=None):
        """Delete one conversation: a direct one with `peer`, or a channel."""
        peer = node_id(peer) if peer else None

        def keep(m):
            if peer:
                return not (m.get("from") == peer or m.get("to") == peer) or m.get("to") == BROADCAST
            if channel is not None:
                return not (m.get("to") == BROADCAST and int(m.get("channel") or 0) == int(channel))
            return True
        with self._lock:
            before = len(self.messages)
            self.messages = [m for m in self.messages if keep(m)]
            gone = before - len(self.messages)
            if gone:
                self._dirty = True
        return gone

    # ---- history --------------------------------------------------------
    def _trim_nodes(self, table):
        if len(table) <= MAX_HISTORY_NODES:
            return
        # Drop the nodes heard longest ago.
        order = sorted(table, key=lambda k: (table[k][-1].get("ts") if table[k] else 0))
        for k in order[:len(table) - MAX_HISTORY_NODES]:
            table.pop(k, None)

    def add_telemetry(self, packet, heard=None):
        dec = packet.get("decoded") or {}
        point = telemetry_point(dec.get("telemetry"))
        nid = node_id(packet.get("fromId") or packet.get("from"))
        if not point or not nid or nid == BROADCAST:
            return None
        point["ts"] = heard if heard is not None else self._clock()
        with self._lock:
            rows = self.telemetry.setdefault(nid, [])
            # A sensor reading and a device reading a second apart are one point.
            if rows and point["ts"] - rows[-1].get("ts", 0) < 2:
                rows[-1].update(point)
            else:
                rows.append(point)
            if len(rows) > MAX_TELEMETRY:
                del rows[:len(rows) - MAX_TELEMETRY]
            self._trim_nodes(self.telemetry)
            self._dirty = True
        return point

    def add_position(self, packet, heard=None):
        dec = packet.get("decoded") or {}
        pos = position_of(dec.get("position"))
        nid = node_id(packet.get("fromId") or packet.get("from"))
        if not pos or not nid or nid == BROADCAST:
            return None
        pos["ts"] = heard if heard is not None else self._clock()
        with self._lock:
            rows = self.positions.setdefault(nid, [])
            if rows and _metres(rows[-1]["lat"], rows[-1]["lon"], pos["lat"], pos["lon"]) < MIN_TRACK_METRES:
                rows[-1]["ts"] = pos["ts"]          # still there: just heard again
            else:
                rows.append(pos)
            if len(rows) > MAX_POSITIONS:
                del rows[:len(rows) - MAX_POSITIONS]
            self._trim_nodes(self.positions)
            self._dirty = True
        return pos

    def add_waypoint(self, packet, heard=None):
        dec = packet.get("decoded") or {}
        w = dec.get("waypoint")
        if not isinstance(w, dict) or not isinstance(w.get("id"), int):
            return None
        key = str(w["id"])
        now = heard if heard is not None else self._clock()
        expire = w.get("expire") or 0
        with self._lock:
            # Meshtastic deletes a waypoint by sending it again already expired.
            if expire and expire <= now:
                self.waypoints.pop(key, None)
                self._dirty = True
                return {"id": w["id"], "deleted": True}
            pos = position_of({"latitudeI": w.get("latitudeI"), "longitudeI": w.get("longitudeI")})
            if not pos:
                return None
            rec = {"id": w["id"], "name": w.get("name") or "", "description": w.get("description") or "",
                   "icon": w.get("icon") or 0, "lat": pos["lat"], "lon": pos["lon"],
                   "expire": expire or None, "locked_to": node_id(w["lockedTo"]) if w.get("lockedTo") else None,
                   "from": node_id(packet.get("fromId") or packet.get("from")), "ts": now}
            self.waypoints[key] = rec
            if len(self.waypoints) > MAX_WAYPOINTS:
                oldest = sorted(self.waypoints, key=lambda k: self.waypoints[k].get("ts") or 0)
                for k in oldest[:len(self.waypoints) - MAX_WAYPOINTS]:
                    self.waypoints.pop(k, None)
            self._dirty = True
            return dict(rec)

    def waypoint_list(self, now=None):
        now = self._clock() if now is None else now
        with self._lock:
            gone = [k for k, w in self.waypoints.items() if w.get("expire") and w["expire"] <= now]
            for k in gone:
                self.waypoints.pop(k, None)
            if gone:
                self._dirty = True
            return [dict(w) for w in self.waypoints.values()]

    def add_neighbors(self, packet, heard=None):
        dec = packet.get("decoded") or {}
        info = dec.get("neighborinfo")
        nid = node_id(packet.get("fromId") or packet.get("from"))
        if not isinstance(info, dict) or not nid:
            return None
        rows = []
        for n in info.get("neighbors") or []:
            if isinstance(n, dict) and n.get("nodeId") is not None:
                rows.append({"id": node_id(n["nodeId"]), "snr": n.get("snr")})
        rec = {"ts": heard if heard is not None else self._clock(), "neighbors": rows}
        with self._lock:
            self.neighbors[nid] = rec
            self._dirty = True
        return rec

    def history(self, nid):
        nid = node_id(nid)
        with self._lock:
            return {"id": nid,
                    "telemetry": [dict(p) for p in self.telemetry.get(nid, [])],
                    "positions": [dict(p) for p in self.positions.get(nid, [])],
                    "neighbors": dict(self.neighbors.get(nid) or {}) or None}

    def neighbor_map(self):
        with self._lock:
            return {k: dict(v) for k, v in self.neighbors.items()}

    # ---- routes and tracks, for the map --------------------------------

    def add_route(self, nid, result):
        """Keep a node's last traceroute (only one with a route), the newest
        MAX_ROUTES nodes."""
        nid = node_id(nid)
        if not nid or not isinstance(result, dict) or not isinstance(result.get("route"), list):
            return
        keep = {k: result[k] for k in ("target", "target_name", "route", "route_back", "hops", "ts")
                if k in result}
        with self._lock:
            self.routes[nid] = keep
            if len(self.routes) > MAX_ROUTES:
                old = sorted(self.routes, key=lambda k: self.routes[k].get("ts") or 0)
                for k in old[:len(self.routes) - MAX_ROUTES]:
                    del self.routes[k]
            self._dirty = True

    def route(self, nid):
        with self._lock:
            r = self.routes.get(node_id(nid))
            return dict(r) if r else None

    def route_map(self):
        with self._lock:
            return {k: dict(v) for k, v in self.routes.items()}

    def tracks(self, since=None, min_points=2):
        """Every node that moved: {id: [[ts, lat, lon], ...]}, oldest first,
        only points from `since` on (all when None)."""
        out = {}
        with self._lock:
            for nid, rows in self.positions.items():
                pts = [[r.get("ts"), r["lat"], r["lon"]] for r in rows
                       if since is None or (r.get("ts") or 0) >= since]
                if len(pts) >= min_points:
                    out[nid] = pts
        return out

    def latest(self):
        """Last telemetry point and position per node, merged into node lists."""
        with self._lock:
            return ({k: dict(v[-1]) for k, v in self.telemetry.items() if v},
                    {k: dict(v[-1]) for k, v in self.positions.items() if v})
