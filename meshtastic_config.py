#!/usr/bin/env python3
"""
meshtastic_config.py - read and change a Meshtastic node's settings, channels
and owner through the link Ragnar already holds (meshtastic_node.MeshLink).

The settings are not written out field by field. They are read from the
firmware's own protobuf descriptors, so every section the installed meshtastic
package knows (LoRa, device, position, power, network, display, Bluetooth,
security and every module) can be shown and changed, and a newer package
brings its new fields along by itself. The app renders the form from the
schema returned here.

Secrets never leave the unit as they are: the private key is not sent at all,
and the Wi-Fi and MQTT passwords come back as SECRET (and a SECRET sent back
means "unchanged").
"""

import base64
import secrets as _secrets

SECRET = "\u2022" * 8
DEFAULT_PSK = bytes([0xd4, 0xf1, 0xbb, 0x3a, 0x20, 0x29, 0x07, 0x59,
                     0xf0, 0xbc, 0xff, 0xab, 0xcf, 0x4e, 0x69, 0x01])

# Never sent to the app; shown as set / not set.
HIDDEN = {("security", "private_key")}
# Sent as SECRET when set; SECRET sent back keeps the old value.
MASKED = {("network", "wifi_psk"), ("mqtt", "password")}
# Not editable from the app (shown only).
READ_ONLY = {("security", "public_key")}
# Bookkeeping fields, not settings.
SKIP_SECTIONS = {"version", "sessionkey", "device_ui"}

# Fields that make the node reboot when written (so the app can say so).
REBOOTS = {"lora", "device", "position", "power", "network", "display", "bluetooth", "security"}


class ConfigError(ValueError):
    pass


def _ftype():
    from google.protobuf.descriptor import FieldDescriptor as F
    return F


def _repeated(f):
    F = _ftype()
    rep = getattr(f, "is_repeated", None)
    return bool(rep) if rep is not None else f.label == F.LABEL_REPEATED


def _kind(f, section=None):
    F = _ftype()
    t = f.type
    if t == F.TYPE_BOOL:
        return "bool"
    if t == F.TYPE_STRING:
        return "string"
    if t == F.TYPE_BYTES:
        return "bytes"
    if t == F.TYPE_ENUM:
        return "enum"
    if t == F.TYPE_MESSAGE:
        return "message"
    if t in (F.TYPE_FLOAT, F.TYPE_DOUBLE):
        return "float"
    if t == F.TYPE_FIXED32 and f.containing_type.name == "IpV4Config":
        return "ipv4"
    if t in (F.TYPE_UINT32, F.TYPE_UINT64, F.TYPE_FIXED32, F.TYPE_FIXED64):
        return "uint"
    return "int"


def schema_of(descriptor, section=None, depth=0):
    """[{name, type, repeated?, values?, fields?, hidden?, masked?, read_only?}]"""
    out = []
    for f in descriptor.fields:
        k = _kind(f)
        item = {"name": f.name, "type": k}
        if _repeated(f):
            item["repeated"] = True
        if k == "enum":
            item["values"] = [v.name for v in f.enum_type.values]
        if k == "message" and depth < 3:
            item["fields"] = schema_of(f.message_type, section, depth + 1)
        key = (section, f.name)
        if key in HIDDEN:
            item["hidden"] = True
        if key in MASKED:
            item["masked"] = True
        if key in READ_ONLY:
            item["read_only"] = True
        out.append(item)
    return out


def _ip_to_str(v):
    v = int(v) & 0xFFFFFFFF
    return ".".join(str((v >> s) & 0xFF) for s in (0, 8, 16, 24))


def _ip_from_str(s):
    parts = str(s).strip().split(".")
    if len(parts) != 4:
        raise ConfigError("not an IPv4 address: %r" % s)
    try:
        b = [int(p) for p in parts]
    except ValueError:
        raise ConfigError("not an IPv4 address: %r" % s)
    if any(x < 0 or x > 255 for x in b):
        raise ConfigError("not an IPv4 address: %r" % s)
    return b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)


def _value_out(f, v, section):
    k = _kind(f)
    if k == "bytes":
        return base64.b64encode(bytes(v)).decode("ascii")
    if k == "enum":
        ev = f.enum_type.values_by_number.get(int(v))
        return ev.name if ev else int(v)
    if k == "message":
        return to_dict(v, section)
    if k == "ipv4":
        return _ip_to_str(v)
    if k == "float":
        return round(float(v), 6)
    return v


def to_dict(msg, section=None):
    """Every field of a config message, defaults included, secrets masked."""
    out = {}
    for f in msg.DESCRIPTOR.fields:
        key = (section, f.name)
        if key in HIDDEN:
            continue
        v = getattr(msg, f.name)
        if _repeated(f):
            out[f.name] = [_value_out(f, x, section) for x in v]
        else:
            out[f.name] = _value_out(f, v, section)
        if key in MASKED:
            out[f.name] = SECRET if out[f.name] else ""
    return out


def _value_in(f, v):
    F = _ftype()
    k = _kind(f)
    name = f.name
    if k == "bool":
        if isinstance(v, bool):
            return v
        if v in (0, 1):
            return bool(v)
        raise ConfigError("%s: expected true or false" % name)
    if k == "string":
        if not isinstance(v, str):
            raise ConfigError("%s: expected text" % name)
        return v
    if k == "bytes":
        if not isinstance(v, str):
            raise ConfigError("%s: expected base64 text" % name)
        try:
            return base64.b64decode(v.strip(), validate=True)
        except Exception:
            raise ConfigError("%s: not valid base64" % name)
    if k == "enum":
        if isinstance(v, str):
            ev = f.enum_type.values_by_name.get(v)
            if ev is None:
                raise ConfigError("%s: unknown value %r" % (name, v))
            return ev.number
        if isinstance(v, int) and not isinstance(v, bool) and v in f.enum_type.values_by_number:
            return v
        raise ConfigError("%s: unknown value %r" % (name, v))
    if k == "ipv4":
        return _ip_from_str(v)
    if k == "float":
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ConfigError("%s: expected a number" % name)
        return float(v)
    # int / uint
    if isinstance(v, bool) or not isinstance(v, (int, float)) or int(v) != v:
        raise ConfigError("%s: expected a whole number" % name)
    v = int(v)
    if k == "uint" and v < 0:
        raise ConfigError("%s: must not be negative" % name)
    bits = 64 if f.type in (F.TYPE_UINT64, F.TYPE_INT64, F.TYPE_SINT64, F.TYPE_FIXED64,
                            F.TYPE_SFIXED64) else 32
    lo, hi = (0, 2 ** bits - 1) if k == "uint" else (-(2 ** (bits - 1)), 2 ** (bits - 1) - 1)
    if not lo <= v <= hi:
        raise ConfigError("%s: out of range" % name)
    return v


def apply(msg, values, section=None):
    """Set `values` ({field: value}) on a config message. Returns the names of
    the fields that changed. Raises ConfigError (and changes nothing) on any
    bad field."""
    if not isinstance(values, dict):
        raise ConfigError("values must be an object")
    work = type(msg)()
    work.CopyFrom(msg)
    changed = []
    fields = msg.DESCRIPTOR.fields_by_name
    for name, v in values.items():
        f = fields.get(name)
        if f is None:
            raise ConfigError("unknown setting %r" % name)
        key = (section, name)
        if key in HIDDEN or key in READ_ONLY:
            raise ConfigError("%s cannot be changed here" % name)
        if key in MASKED and v == SECRET:
            continue
        k = _kind(f)
        if k == "message" and not _repeated(f):
            if not isinstance(v, dict):
                raise ConfigError("%s: expected an object" % name)
            sub = getattr(work, name)
            inner = apply(sub, v, section)
            if inner:
                changed.extend("%s.%s" % (name, x) for x in inner)
            continue
        if _repeated(f):
            if not isinstance(v, list):
                raise ConfigError("%s: expected a list" % name)
            if k == "message":
                raise ConfigError("%s cannot be changed here" % name)
            new = [_value_in(f, x) for x in v]
            if list(getattr(work, name)) != new:
                del getattr(work, name)[:]
                getattr(work, name).extend(new)
                changed.append(name)
            continue
        new = _value_in(f, v)
        if getattr(work, name) != new:
            setattr(work, name, new)
            changed.append(name)
    if changed:
        msg.CopyFrom(work)
    return changed


# ---- channels --------------------------------------------------------------

def psk_kind(psk):
    """'none', 'default', 'simple<N>' (the well-known key with its last byte
    changed), 'aes128' or 'aes256'."""
    b = bytes(psk or b"")
    if len(b) == 0:
        return "none"
    if len(b) == 1:
        n = b[0]
        return "none" if n == 0 else ("default" if n == 1 else "simple%d" % (n - 1))
    if b == DEFAULT_PSK:
        return "default"
    return "aes128" if len(b) == 16 else ("aes256" if len(b) == 32 else "custom")


def new_psk(kind):
    """A key for a channel: 'random' (AES-256), 'random128', 'default', 'none'."""
    if kind in ("random", "random256", "aes256"):
        return _secrets.token_bytes(32)
    if kind in ("random128", "aes128"):
        return _secrets.token_bytes(16)
    if kind == "default":
        return bytes([1])
    if kind == "none":
        return bytes([0])
    raise ConfigError("unknown key kind %r" % kind)


def channel_dict(ch):
    from meshtastic.protobuf import channel_pb2
    s = ch.settings
    role = channel_pb2.Channel.Role.Name(ch.role)
    ms = s.module_settings if s.HasField("module_settings") else None
    psk = bytes(s.psk)
    return {"index": ch.index, "role": role, "name": s.name,
            "psk": base64.b64encode(psk).decode("ascii"), "psk_kind": psk_kind(psk),
            "uplink": bool(s.uplink_enabled), "downlink": bool(s.downlink_enabled),
            "position_precision": ms.position_precision if ms else 0,
            "muted": bool(getattr(ms, "is_muted", False)) if ms else False,
            "id": s.id}


def channel_label(ch_dict, preset=None):
    """What the apps call a channel: its name, or for the primary with no
    name the modem preset ("LongFast")."""
    if ch_dict.get("name"):
        return ch_dict["name"]
    if ch_dict.get("role") == "PRIMARY" and preset:
        return "".join(w.capitalize() for w in str(preset).split("_"))
    return "Channel %d" % ch_dict.get("index", 0)


def apply_channel(ch, values):
    """Change one channel from {name, psk | psk_kind, role, uplink, downlink,
    position_precision, muted}. Returns the changed keys."""
    from meshtastic.protobuf import channel_pb2
    if not isinstance(values, dict):
        raise ConfigError("values must be an object")
    work = channel_pb2.Channel()
    work.CopyFrom(ch)
    s = work.settings
    changed = []
    if "name" in values:
        name = values["name"]
        if not isinstance(name, str):
            raise ConfigError("name: expected text")
        if len(name.encode("utf-8")) > 11:
            raise ConfigError("name: at most 11 bytes")
        if s.name != name:
            s.name = name
            changed.append("name")
    if "psk_kind" in values and values["psk_kind"] not in (None, "keep"):
        s.psk = new_psk(values["psk_kind"])
        changed.append("psk")
    elif "psk" in values and values["psk"] is not None:
        try:
            key = base64.b64decode(str(values["psk"]).strip(), validate=True)
        except Exception:
            raise ConfigError("psk: not valid base64")
        if len(key) not in (0, 1, 16, 32):
            raise ConfigError("psk: a key is 0, 1, 16 or 32 bytes")
        if bytes(s.psk) != key:
            s.psk = key
            changed.append("psk")
    if "role" in values:
        try:
            role = channel_pb2.Channel.Role.Value(str(values["role"]))
        except ValueError:
            raise ConfigError("role: unknown value %r" % values["role"])
        if work.index == 0 and role != channel_pb2.Channel.Role.PRIMARY:
            raise ConfigError("the first channel is always the primary one")
        if work.index != 0 and role == channel_pb2.Channel.Role.PRIMARY:
            raise ConfigError("only the first channel can be the primary one")
        if work.role != role:
            work.role = role
            changed.append("role")
    for key, field in (("uplink", "uplink_enabled"), ("downlink", "downlink_enabled")):
        if key in values:
            if not isinstance(values[key], bool):
                raise ConfigError("%s: expected true or false" % key)
            if getattr(s, field) != values[key]:
                setattr(s, field, values[key])
                changed.append(key)
    if "position_precision" in values:
        v = values["position_precision"]
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 32:
            raise ConfigError("position_precision: 0 to 32")
        if s.module_settings.position_precision != v:
            s.module_settings.position_precision = v
            changed.append("position_precision")
    if "muted" in values:
        if not isinstance(values["muted"], bool):
            raise ConfigError("muted: expected true or false")
        if hasattr(s.module_settings, "is_muted") and s.module_settings.is_muted != values["muted"]:
            s.module_settings.is_muted = values["muted"]
            changed.append("muted")
    if changed:
        if work.role == channel_pb2.Channel.Role.DISABLED and work.index != 0 and "role" not in values:
            work.role = channel_pb2.Channel.Role.SECONDARY      # a new channel
        ch.CopyFrom(work)
    return changed


def section_names(local_config, module_config):
    cfg = [f.name for f in local_config.DESCRIPTOR.fields if f.name not in SKIP_SECTIONS]
    mod = [f.name for f in module_config.DESCRIPTOR.fields if f.name not in SKIP_SECTIONS]
    return cfg, mod


def admin_message_for(kind, name, local_config, module_config):
    """An AdminMessage that writes one whole section. The library's own
    writeConfig knows a fixed list and exits the process on any other name."""
    from meshtastic.protobuf import admin_pb2
    p = admin_pb2.AdminMessage()
    if kind == "config":
        getattr(p.set_config, name).CopyFrom(getattr(local_config, name))
    else:
        getattr(p.set_module_config, name).CopyFrom(getattr(module_config, name))
    return p
