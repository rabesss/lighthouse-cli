"""Private ephemeral Secret Service over an isolated dbus-daemon.

The fixture starts its own ``dbus-daemon`` on a short private Unix socket and
implements the small subset of ``org.freedesktop.secrets`` used by both
``keyring``/``secretstorage`` (reference) and ``libsecret`` (native).  No
desktop session bus, GNOME keyring daemon, or real host keyring is touched.
"""
from __future__ import annotations

import base64 as _b64
import hmac
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from hashlib import sha256
from pathlib import Path
from typing import Any

from .harness import REF_DEPS


SERVICE_PATH = "/org/freedesktop/secrets"
COLLECTION_PATH = "/org/freedesktop/secrets/collection/default"
ALIAS_PATH = "/org/freedesktop/secrets/aliases/default"
SERVICE_IFACE = "org.freedesktop.Secret.Service"
COLLECTION_IFACE = "org.freedesktop.Secret.Collection"
ITEM_IFACE = "org.freedesktop.Secret.Item"
SESSION_IFACE = "org.freedesktop.Secret.Session"
PROPS_IFACE = "org.freedesktop.DBus.Properties"
DH_ALGORITHM = "dh-ietf1024-sha256-aes128-cbc-pkcs7"
PLAIN_ALGORITHM = "plain"


def _import_jeepney() -> tuple[Any, ...]:
    if str(REF_DEPS) not in sys.path:
        sys.path.insert(0, str(REF_DEPS))
    from jeepney import (
        DBusAddress,
        HeaderFields,
        MessageType,
        new_error,
        new_method_return,
    )
    from jeepney.bus_messages import DBusNameFlags, message_bus
    from jeepney.io.blocking import Proxy, open_dbus_connection

    return (
        DBusAddress,
        HeaderFields,
        MessageType,
        new_error,
        new_method_return,
        DBusNameFlags,
        message_bus,
        Proxy,
        open_dbus_connection,
    )


def _variant_value(value: Any) -> Any:
    if isinstance(value, tuple) and len(value) == 2 and isinstance(value[0], str):
        return value[1]
    return value


def _variant_dict_to_plain(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    return {str(key): _variant_value(item) for key, item in value.items()}


class PrivateSecretService:
    """Context manager owning one private D-Bus daemon and Secret Service."""

    def __init__(self) -> None:
        self._root: Path | None = None
        self._proc: subprocess.Popen[str] | None = None
        self.address = ""
        self._conn: Any = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._items: list[dict[str, Any]] = []
        self._sessions: dict[str, dict[str, Any]] = {}
        self._method_log: list[tuple[str, str, str]] = []
        self._handler_errors: list[str] = []
        self._next_item = 1
        self._next_session = 1
        self._api: tuple[Any, ...] | None = None

    def __enter__(self) -> "PrivateSecretService":
        (
            _dbus_address,
            _hf,
            _msg_type,
            _err,
            _ret,
            dbus_flags,
            bus_msg,
            proxy_cls,
            open_conn,
        ) = _import_jeepney()
        self._api = _import_jeepney()
        self._root = Path(tempfile.mkdtemp(prefix="lh-kr-", dir="/tmp"))
        self._root.chmod(0o700)
        socket_path = self._root / "bus"
        conf = self._root / "bus.conf"
        conf.write_text(
            "<!DOCTYPE busconfig PUBLIC "
            '"-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN" '
            '"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">\n'
            "<busconfig>\n"
            "  <type>session</type>\n"
            f"  <listen>unix:path={socket_path}</listen>\n"
            "  <auth>EXTERNAL</auth>\n"
            '  <policy context="default">\n'
            '    <allow user="*"/>\n'
            '    <allow own="*"/>\n'
            '    <allow send_type="method_call"/>\n'
            '    <allow send_type="method_return"/>\n'
            '    <allow send_type="error"/>\n'
            '    <allow send_type="signal"/>\n'
            '    <allow receive_type="method_call"/>\n'
            '    <allow receive_type="method_return"/>\n'
            '    <allow receive_type="error"/>\n'
            '    <allow receive_type="signal"/>\n'
            "  </policy>\n"
            "</busconfig>\n",
            encoding="utf-8",
        )
        conf.chmod(0o600)
        dbus_daemon = shutil.which("dbus-daemon") or "/usr/bin/dbus-daemon"
        self._proc = subprocess.Popen(
            [dbus_daemon, "--config-file", str(conf), "--nofork", "--print-address=1"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self._proc.stdout is not None
        address = self._proc.stdout.readline().strip()
        if not address:
            stderr = ""
            if self._proc.poll() is None:
                self._proc.terminate()
            if self._proc.stderr is not None:
                stderr = self._proc.stderr.read().strip()
            raise RuntimeError(f"private dbus-daemon failed to start: {stderr[:200]}")
        self.address = address
        self._conn = open_conn(bus=self.address, auth_timeout=2.0)
        reply = proxy_cls(bus_msg, self._conn).RequestName(
            "org.freedesktop.secrets", dbus_flags.do_not_queue
        )
        if not reply or reply[0] not in (1, 4):
            raise RuntimeError("private Secret Service could not own bus name")
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=3)
            if self._proc.stdout is not None:
                self._proc.stdout.close()
            if self._proc.stderr is not None:
                self._proc.stderr.close()
        if self._root is not None:
            shutil.rmtree(self._root, ignore_errors=True)

    # -- test-side inspection helpers ----------------------------------------

    def items_snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "path": item["path"],
                    "label": item["label"],
                    "attributes": dict(item["attributes"]),
                    "secret": bytes(item["secret"]),
                    "content_type": item["content_type"],
                }
                for item in self._items
            ]

    def method_log(self) -> list[tuple[str, str, str]]:
        with self._lock:
            return list(self._method_log)

    def handler_errors(self) -> list[str]:
        with self._lock:
            return list(self._handler_errors)

    def set_item_secret(self, query: dict[str, str], value: bytes) -> None:
        with self._lock:
            for item in self._items:
                if all(item["attributes"].get(k) == v for k, v in query.items()):
                    item["secret"] = bytes(value)
                    item["modified"] = int(__import__("time").time())
                    return
        raise AssertionError("keyring fixture item not found for update")

    def delete_items(self, query: dict[str, str] | None = None) -> int:
        with self._lock:
            if query is None:
                removed = len(self._items)
                self._items.clear()
                return removed
            keep = []
            removed = 0
            for item in self._items:
                if all(item["attributes"].get(k) == v for k, v in query.items()):
                    removed += 1
                else:
                    keep.append(item)
            self._items = keep
            return removed

    # -- D-Bus server loop ---------------------------------------------------

    def _serve(self) -> None:
        api = self._api
        assert api is not None
        _dbus_address, _hf, msg_type, _err, _ret, _flags, _bus, _proxy, _open = api
        from jeepney import HeaderFields, MessageType, new_error, new_method_return

        while not self._stop.is_set():
            try:
                msg = self._conn.receive(timeout=0.1)
            except TimeoutError:
                continue
            except OSError:
                break
            if msg.header.message_type != MessageType.method_call:
                continue
            try:
                reply = self._handle(msg)
            except Exception as exc:  # fixture bug must be visible, not hang CLI
                with self._lock:
                    self._handler_errors.append(exc.__class__.__name__)
                reply = new_error(
                    msg,
                    "org.freedesktop.DBus.Error.Failed",
                    "s",
                    (f"fixture error {exc.__class__.__name__}",),
                )
            try:
                self._conn.send(reply)
            except OSError:
                break

    def _handle(self, msg: Any) -> Any:
        api = self._api
        assert api is not None
        from jeepney import HeaderFields, new_method_return

        fields = msg.header.fields
        path = str(fields.get(HeaderFields.path, ""))
        iface = str(fields.get(HeaderFields.interface, ""))
        member = str(fields.get(HeaderFields.member, ""))
        signature = str(fields.get(HeaderFields.signature, ""))
        body = tuple(msg.body) if isinstance(msg.body, tuple) else (msg.body,)
        with self._lock:
            self._method_log.append((path, iface, member))

        if iface == PROPS_IFACE:
            if member == "Get":
                target_iface, name = body
                return new_method_return(
                    msg, "v", ((self._property_sig(path, target_iface, name),
                                self._property(path, target_iface, name)),)
                )
            if member == "GetAll":
                target_iface = body[0]
                props = self._all_properties(path, target_iface)
                return new_method_return(msg, "a{sv}", (props,))
            if member == "Set":
                return new_method_return(msg)
            raise AssertionError(f"unsupported Properties call {member}")

        if path in (COLLECTION_PATH, ALIAS_PATH) and iface == COLLECTION_IFACE:
            if member == "SearchItems":
                query = dict(body[0])
                return new_method_return(msg, "ao", (self._search(query),))
            if member == "CreateItem":
                properties = _variant_dict_to_plain(body[0])
                secret = self._decode_secret(body[1])
                replace = bool(body[2]) if len(body) > 2 else False
                item_path = self._create_item(properties, secret, replace)
                return new_method_return(msg, "oo", (item_path, "/"))
            if member == "Delete":
                return new_method_return(msg, "o", ("/",))
            raise AssertionError(f"unsupported Collection call {member}")

        if path.startswith(COLLECTION_PATH + "/item") and iface == ITEM_IFACE:
            item = self._find_by_path(path)
            if member == "GetSecret":
                session_path = str(body[0])
                return new_method_return(msg, "(oayays)", (self._get_secret(item, session_path),))
            if member == "SetSecret":
                secret = self._decode_secret(body[0])
                with self._lock:
                    item["secret"] = secret[2]
                    item["content_type"] = secret[3]
                return new_method_return(msg)
            if member == "Delete":
                with self._lock:
                    self._items = [existing for existing in self._items if existing is not item]
                return new_method_return(msg, "o", ("/",))
            raise AssertionError(f"unsupported Item call {member}")

        if path.startswith("/org/freedesktop/secrets/session/") and iface == SESSION_IFACE:
            if member == "Close":
                with self._lock:
                    self._sessions.pop(path, None)
                return new_method_return(msg)
            raise AssertionError(f"unsupported Session call {member}")

        if path == SERVICE_PATH and iface == SERVICE_IFACE:
            if member == "OpenSession":
                algorithm = str(body[0])
                input_value = _variant_value(body[1])
                return new_method_return(
                    msg, "vo", self._open_session(algorithm, input_value)
                )
            if member == "SearchItems":
                query = dict(body[0])
                return new_method_return(
                    msg, "aoao", (self._search(query), [])
                )
            if member == "Unlock":
                paths = list(body[0]) if body else []
                return new_method_return(msg, "aoo", (paths, "/"))
            if member == "Lock":
                paths = list(body[0]) if body else []
                return new_method_return(msg, "aoo", (paths, "/"))
            if member == "ReadAlias":
                return new_method_return(msg, "o", (COLLECTION_PATH,))
            if member == "CreateCollection":
                return new_method_return(msg, "oo", (COLLECTION_PATH, "/"))
            if member == "GetSecrets":
                item_paths = list(body[0])
                session_path = str(body[1])
                result: dict[str, Any] = {}
                for item_path in item_paths:
                    item = self._find_by_path(item_path)
                    result[item_path] = self._get_secret(item, session_path)
                return new_method_return(msg, "a{o(oayays)}", (result,))
            raise AssertionError(f"unsupported Service call {member}")

        if path == SERVICE_PATH and iface in {
            "org.freedesktop.DBus.Introspectable",
            "org.freedesktop.DBus.Peer",
        }:
            if member == "Introspect":
                return new_method_return(
                    msg, "s", ("<node><interface name='org.freedesktop.Secret.Service'/></node>",)
                )
            return new_method_return(msg)

        raise AssertionError(f"unsupported call {iface}.{member} at {path}")

    # -- property helpers ----------------------------------------------------

    def _property_sig(self, path: str, iface: str, name: str) -> str:
        return "ao" if name in {"Collections", "Items"} else (
            "b" if name == "Locked" else (
                "a{ss}" if name == "Attributes" else (
                    "t" if name in {"Created", "Modified"} else "s"
                )
            )
        )

    def _property(self, path: str, iface: str, name: str) -> Any:
        if path == SERVICE_PATH and name == "Collections":
            return [COLLECTION_PATH]
        if path in (COLLECTION_PATH, ALIAS_PATH):
            if name == "Items":
                with self._lock:
                    return [item["path"] for item in self._items]
            if name == "Label":
                return "Default"
            if name == "Locked":
                return False
            if name in {"Created", "Modified"}:
                return 1
        if path.startswith(COLLECTION_PATH + "/item"):
            item = self._find_by_path(path)
            if name == "Locked":
                return False
            if name == "Attributes":
                return dict(item["attributes"])
            if name == "Label":
                return item["label"]
            if name in {"Created", "Modified"}:
                return item[name.lower()]
        raise AssertionError(f"unknown property {path} {iface}.{name}")

    def _all_properties(self, path: str, iface: str) -> dict[str, tuple[str, Any]]:
        names: list[str]
        if path == SERVICE_PATH:
            names = ["Collections"]
        elif path in (COLLECTION_PATH, ALIAS_PATH):
            names = ["Items", "Label", "Locked", "Created", "Modified"]
        else:
            names = ["Locked", "Attributes", "Label", "Created", "Modified"]
        return {
            name: (self._property_sig(path, iface, name), self._property(path, iface, name))
            for name in names
        }

    # -- item/session helpers ------------------------------------------------

    def _search(self, query: dict[str, str]) -> list[str]:
        with self._lock:
            return [
                item["path"]
                for item in self._items
                if all(item["attributes"].get(key) == value for key, value in query.items())
            ]

    def _find_by_path(self, path: str) -> dict[str, Any]:
        with self._lock:
            for item in self._items:
                if item["path"] == path:
                    return item
        raise AssertionError("keyring fixture item path not found")

    def _create_item(
        self,
        properties: dict[str, Any],
        secret: tuple[str, bytes, bytes, str],
        replace: bool,
    ) -> str:
        label = str(properties.get("org.freedesktop.Secret.Item.Label", "item"))
        attrs = properties.get("org.freedesktop.Secret.Item.Attributes", {})
        if not isinstance(attrs, dict):
            attrs = {}
        attrs = {str(k): str(v) for k, v in attrs.items()}
        with self._lock:
            if replace:
                for item in self._items:
                    if item["attributes"] == attrs:
                        item["label"] = label
                        item["secret"] = secret[2]
                        item["content_type"] = secret[3]
                        item["modified"] = int(__import__("time").time())
                        return item["path"]
            path = f"{COLLECTION_PATH}/item{self._next_item}"
            self._next_item += 1
            now = int(__import__("time").time())
            self._items.append(
                {
                    "path": path,
                    "label": label,
                    "attributes": attrs,
                    "secret": secret[2],
                    "content_type": secret[3],
                    "created": now,
                    "modified": now,
                }
            )
            return path

    def _open_session(self, algorithm: str, input_value: Any) -> tuple[tuple[str, Any], str]:
        with self._lock:
            session_path = f"/org/freedesktop/secrets/session/s{self._next_session}"
            self._next_session += 1
        if algorithm == DH_ALGORITHM:
            if str(REF_DEPS) not in sys.path:
                sys.path.insert(0, str(REF_DEPS))
            from secretstorage.dhcrypto import DH_PRIME_1024
            from cryptography.hazmat.primitives import serialization  # noqa: F401

            client_public_bytes = bytes(input_value)
            if not 0 < len(client_public_bytes) <= 128:  # unpadded big-endian integer
                raise AssertionError("invalid DH client public key length")
            client_public = int.from_bytes(client_public_bytes, "big")
            private = int.from_bytes(os.urandom(0x80), "big")
            server_public = pow(2, private, DH_PRIME_1024)
            shared = pow(client_public, private, DH_PRIME_1024).to_bytes(128, "big")
            pseudo = hmac.new(b"\x00" * 0x20, shared, sha256).digest()
            aes_key = hmac.new(pseudo, b"\x01", sha256).digest()[:0x10]
            with self._lock:
                self._sessions[session_path] = {"aes_key": aes_key, "encrypted": True}
            return (("ay", server_public.to_bytes(128, "big")), session_path)
        if algorithm == PLAIN_ALGORITHM:
            with self._lock:
                self._sessions[session_path] = {"aes_key": None, "encrypted": False}
            return (("s", ""), session_path)
        raise AssertionError(f"unsupported Secret Service algorithm {algorithm}")

    def _secret_crypto(self, session_path: str) -> dict[str, Any]:
        with self._lock:
            session = self._sessions.get(session_path)
        if session is None:
            raise AssertionError("unknown Secret Service session path")
        return session

    def _decode_secret(self, secret: tuple[Any, ...]) -> tuple[str, bytes, bytes, str]:
        session_path = str(secret[0])
        params = bytes(secret[1])
        value = bytes(secret[2])
        content_type = str(secret[3])
        session = self._secret_crypto(session_path)
        if not session["encrypted"]:
            return session_path, b"", value, content_type
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        decryptor = Cipher(
            algorithms.AES(session["aes_key"]), modes.CBC(params)
        ).decryptor()
        padded = decryptor.update(value) + decryptor.finalize()
        pad = padded[-1]
        if pad < 1 or pad > 16:
            raise AssertionError("invalid PKCS7 padding in Secret Service secret")
        return session_path, params, padded[:-pad], content_type

    def _get_secret(self, item: dict[str, Any], session_path: str) -> tuple[str, bytes, bytes, str]:
        session = self._secret_crypto(session_path)
        plain = bytes(item["secret"])
        content_type = str(item["content_type"])
        if not session["encrypted"]:
            return session_path, b"", plain, content_type
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        pad = 16 - (len(plain) % 16)
        padded = plain + bytes([pad]) * pad
        iv = os.urandom(16)
        encryptor = Cipher(
            algorithms.AES(session["aes_key"]), modes.CBC(iv)
        ).encryptor()
        sealed = encryptor.update(padded) + encryptor.finalize()
        return session_path, iv, sealed, content_type
