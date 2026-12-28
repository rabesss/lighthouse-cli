"""Reference/native parity cases for the OS keyring credential source.

Each case runs inside a private, ephemeral D-Bus daemon with a minimal Secret
Service implementation.  Reference ``keyring``/``secretstorage`` and native
``libsecret`` use their own documented entry names and ciphertext formats;
assertions compare semantic behavior: source selection, create-on-seal, key
reuse, recorded provider across environment toggling, wrong/malformed key
failure, and absence of legacy-entry migration.
"""
from __future__ import annotations

import base64
import json
import os
from typing import Any

from .cases_core import (
    REF_NO_COOKIES,
    UNATTENDED_OFF,
    _assert_import_success,
    _assert_no_secret_result,
    _status_fields,
    canonical_message,
    case,
)
from .cases_sso import (
    DEFAULT_PASSPHRASE,
    ORIGIN,
    _assert_config_private,
    _decrypt_artifact,
)
from .harness import (
    Result,
    TargetCase,
    assert_modes,
    assert_no_secret_tree,
    read_json_file,
    synthetic_cookies,
    synthetic_secret_map,
    whoami_scenario,
)
from .keyring_fixture import PrivateSecretService
from .store_helpers import (
    native_decrypt_keyring_artifact,
    reference_decrypt_keyring_artifact,
)


def _keyring_env(tc: TargetCase, bus: PrivateSecretService) -> dict[str, str | None]:
    extra: dict[str, str | None] = {"DBUS_SESSION_BUS_ADDRESS": bus.address}
    if not tc.is_native:
        extra["PYTHON_KEYRING_BACKEND"] = None
    return extra


def _assert_keyring_item(tc: TargetCase, bus: PrivateSecretService) -> dict[str, Any]:
    items = bus.items_snapshot()
    if len(items) != 1:
        raise AssertionError(f"expected one keyring item, saw {len(items)}")
    item = items[0]
    attrs = item["attributes"]
    if tc.is_native:
        if attrs.get("service") != "lh" or attrs.get("username") != "credential-key":
            raise AssertionError("native keyring entry attributes mismatch")
        if attrs.get("service") == "lighthouse-cli":
            raise AssertionError("native keyring used the legacy Python entry name")
        try:
            raw = base64.b64decode(item["secret"], validate=True)
        except Exception:
            raise AssertionError("native keyring entry is not base64 key material") from None
        if len(raw) != 32:
            raise AssertionError("native keyring entry key length mismatch")
        return {"item": item, "native_key": raw}
    if attrs.get("service") != "lighthouse-cli" or attrs.get("username") != "credential-key":
        raise AssertionError("reference keyring entry attributes mismatch")
    if attrs.get("application") != "Python keyring library":
        raise AssertionError("reference keyring application attribute mismatch")
    try:
        key_text = item["secret"].decode("ascii")
        raw = base64.urlsafe_b64decode(key_text.encode("ascii"))
    except Exception:
        raise AssertionError("reference keyring entry is not a Fernet key string") from None
    if len(raw) != 32:
        raise AssertionError("reference keyring Fernet key length mismatch")
    return {"item": item, "reference_key": key_text}


def _assert_keyring_session(
    tc: TargetCase,
    key_material: dict[str, Any],
    cookies: dict[str, str],
) -> tuple[dict[str, Any], dict[str, Any]]:
    path = tc.cookie_file
    if not path.is_file():
        raise AssertionError("saved keyring session artifact is missing")
    assert_modes(path, 0o600)
    blob = path.read_bytes()
    for value in cookies.values():
        if value.encode() in blob:
            raise AssertionError("keyring session artifact exposed a cookie value")
    if tc.is_native:
        metadata, secret = native_decrypt_keyring_artifact(path, key_material["native_key"])
        if metadata.get("purpose") != "session" or metadata.get("origin") != ORIGIN:
            raise AssertionError("native keyring session envelope metadata mismatch")
        if secret.get("origin") != ORIGIN or type(secret.get("extracted_at_unix")) is not int:
            raise AssertionError("native keyring session plaintext binding mismatch")
    else:
        metadata, secret = reference_decrypt_keyring_artifact(
            path, key_material["reference_key"]
        )
        if "extracted_at" not in metadata:
            raise AssertionError("reference keyring session metadata lacks extracted_at")
        if ORIGIN.encode() in blob:
            raise AssertionError("reference keyring session embedded plaintext origin")
    if secret.get("cookies") != cookies:
        raise AssertionError("keyring session decrypted cookies mismatch")
    return metadata, secret


def _assert_passphrase_session(tc: TargetCase, cookies: dict[str, str]) -> None:
    doc = read_json_file(tc.cookie_file)
    if not isinstance(doc, dict) or doc.get("key_source") != "passphrase":
        raise AssertionError("passphrase-sealed session did not record passphrase source")
    metadata, secret = _decrypt_artifact(tc, tc.cookie_file)
    if secret.get("cookies") != cookies:
        raise AssertionError("passphrase-sealed session cookies mismatch")
    if tc.is_native and (metadata.get("purpose") != "session" or metadata.get("origin") != ORIGIN):
        raise AssertionError("native passphrase session envelope mismatch")


def _run_keyring_import(
    tc: TargetCase,
    bus: PrivateSecretService,
    cookies: dict[str, str],
    *,
    passphrase: str | None = None,
) -> Result:
    result = tc.run(
        ["auth", "import-session", "--json"],
        stdin=json.dumps({"origin": ORIGIN, "cookies": cookies}),
        passphrase=passphrase,
        extra_env=_keyring_env(tc, bus),
    )
    _assert_import_success(tc, result, cookies, synthetic_secret_map(cookies))
    return result


def _run_keyring_status(
    tc: TargetCase,
    bus: PrivateSecretService,
    cookies: dict[str, str],
    *,
    passphrase: str | None = None,
    expect_ok: bool,
) -> tuple[Result, dict[str, Any]]:
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    result = tc.run(
        ["auth", "status", "--json"],
        passphrase=passphrase,
        extra_env=_keyring_env(tc, bus),
    )
    _assert_no_secret_result(result, secrets)
    if expect_ok:
        if result.exit_code != 0:
            raise AssertionError(f"keyring status exited {result.exit_code}")
        if len(result.requests) != 1:
            raise AssertionError("keyring status did not issue one whoami request")
        if result.stderr.strip():
            raise AssertionError("successful keyring status wrote stderr")
        fields = _status_fields(tc, result)
        if fields.get("ok") is not True or fields["valid"] is not True:
            raise AssertionError("keyring status did not report valid=true")
        return result, fields
    if result.exit_code != 1:
        raise AssertionError(f"failed keyring status exited {result.exit_code}")
    if result.requests:
        raise AssertionError("failed keyring status contacted the network")
    fields = _status_fields(tc, result)
    if fields["valid"] is not False or fields["unattended_login"] != UNATTENDED_OFF:
        raise AssertionError("failed keyring status did not fail closed")
    if canonical_message(fields.get("error") or "") != canonical_message(REF_NO_COOKIES):
        raise AssertionError("failed keyring status error message mismatch")
    lines = result.stderr.strip().splitlines()
    if len(lines) < 2 or any(not line.startswith("Warning:") for line in lines[:-1]):
        raise AssertionError("failed keyring status stderr lacks warning before error")
    if canonical_message(lines[-1]) != canonical_message(f"Error: {REF_NO_COOKIES}"):
        raise AssertionError("failed keyring status stderr error line mismatch")
    if "Traceback" in result.stdout or "Traceback" in result.stderr:
        raise AssertionError("failed keyring status leaked a traceback")
    return result, fields


@case(
    "AUTH18-keyring-import-creates-entry-and-seals",
    "keyring source creates one entry on seal and decrypts the sealed session",
    "AUTH-18",
    "AUTH-17",
    "AUTH-19",
)
def keyring_import_creates_entry_and_seals(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("KR1")
    secrets = synthetic_secret_map(cookies)
    with PrivateSecretService() as bus:
        _run_keyring_import(tc, bus, cookies, passphrase=None)
        key_material = _assert_keyring_item(tc, bus)
        _assert_keyring_session(tc, key_material, cookies)
        if bus.handler_errors():
            raise AssertionError(
                "private Secret Service reported internal fixture errors"
            )
        methods = {(member) for _path, _iface, member in bus.method_log()}
        if "CreateItem" not in methods:
            raise AssertionError("keyring seal did not call Secret Service CreateItem")
        if (tc.config / "credentials.json").exists() or (tc.config / "mfa_pending.json").exists():
            raise AssertionError("keyring import created unrelated artifacts")
        assert_no_secret_tree(tc.config, secrets)
        _assert_config_private(tc, secrets)
    return {"keyring_items": 1}


@case(
    "AUTH18-keyring-reuses-entry-and-recorded-provider",
    "keyring entry is reused and recorded provider survives passphrase toggling",
    "AUTH-18",
    "AUTH-17",
    "AUTH-19",
)
def keyring_reuses_entry_and_recorded_provider(tc: TargetCase) -> dict[str, Any]:
    first = synthetic_cookies("KR2A")
    second = synthetic_cookies("KR2B")
    secrets = synthetic_secret_map({**first, **second})
    with PrivateSecretService() as bus:
        _run_keyring_import(tc, bus, first, passphrase=None)
        material1 = _assert_keyring_item(tc, bus)
        item_bytes1 = material1["item"]["secret"]
        cookie_bytes1 = tc.cookie_file.read_bytes()
        _assert_keyring_session(tc, material1, first)

        # Recorded keyring provider still decrypts when an unrelated
        # passphrase is present in the environment.
        _run_keyring_status(tc, bus, first, passphrase="unrelated-passphrase", expect_ok=True)
        material_after_toggle = _assert_keyring_item(tc, bus)
        if material_after_toggle["item"]["secret"] != item_bytes1:
            raise AssertionError("status with unrelated passphrase changed keyring key")
        if tc.cookie_file.read_bytes() != cookie_bytes1:
            raise AssertionError("status with unrelated passphrase modified session file")

        _run_keyring_import(tc, bus, second, passphrase=None)
        material2 = _assert_keyring_item(tc, bus)
        if material2["item"]["secret"] != item_bytes1:
            raise AssertionError("keyring import did not reuse the existing key")
        if material2["item"]["path"] != material1["item"]["path"]:
            raise AssertionError("keyring import created a second keyring entry")
        if tc.cookie_file.read_bytes() == cookie_bytes1:
            raise AssertionError("keyring import did not reseal with a fresh nonce")
        _assert_keyring_session(tc, material2, second)
        _run_keyring_status(tc, bus, second, passphrase=None, expect_ok=True)
        if bus.handler_errors():
            raise AssertionError("private Secret Service reported internal fixture errors")
        assert_no_secret_tree(tc.config, secrets)
        _assert_config_private(tc, secrets)
    return {"keyring_items": 1, "provider_toggle": True}


@case(
    "AUTH18-keyring-passphrase-precedence",
    "passphrase wins over an available keyring and recorded passphrase ignores keyring",
    "AUTH-18",
    "AUTH-17",
)
def keyring_passphrase_precedence(tc: TargetCase) -> dict[str, Any]:
    first = synthetic_cookies("KR3A")
    second = synthetic_cookies("KR3B")
    secrets = synthetic_secret_map({**first, **second})
    with PrivateSecretService() as bus:
        _run_keyring_import(tc, bus, first, passphrase=DEFAULT_PASSPHRASE)
        if bus.items_snapshot():
            raise AssertionError("passphrase source created a keyring entry")
        if any(
            member in {"CreateItem", "SearchItems", "OpenSession", "GetSecrets"}
            for _path, _iface, member in bus.method_log()
        ):
            raise AssertionError("passphrase source accessed Secret Service")
        _assert_passphrase_session(tc, first)
        cookie_bytes = tc.cookie_file.read_bytes()

        # A wrong passphrase must not silently fall back to the available keyring.
        _run_keyring_status(tc, bus, first, passphrase="wrong-passphrase", expect_ok=False)
        if bus.items_snapshot():
            raise AssertionError("wrong passphrase created a keyring entry")
        if tc.cookie_file.read_bytes() != cookie_bytes:
            raise AssertionError("wrong passphrase modified passphrase-sealed session")
        _run_keyring_status(tc, bus, first, passphrase=DEFAULT_PASSPHRASE, expect_ok=True)
        if bus.items_snapshot():
            raise AssertionError("recorded passphrase resolved to keyring")

        _run_keyring_import(tc, bus, second, passphrase=None)
        material = _assert_keyring_item(tc, bus)
        _assert_keyring_session(tc, material, second)
        if bus.handler_errors():
            raise AssertionError("private Secret Service reported internal fixture errors")
        assert_no_secret_tree(tc.config, secrets)
        _assert_config_private(tc, secrets)
    return {"passphrase_wins": True, "keyring_items": 1}


@case(
    "AUTH18-keyring-wrong-or-malformed-key-fails-closed",
    "wrong or malformed keyring key fails closed without rewriting state",
    "AUTH-18",
    "AUTH-19",
    "AUTH-26",
)
def keyring_wrong_or_malformed_key_fails_closed(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("KR4")
    secrets = synthetic_secret_map(cookies)
    with PrivateSecretService() as bus:
        _run_keyring_import(tc, bus, cookies, passphrase=None)
        material = _assert_keyring_item(tc, bus)
        original_secret = material["item"]["secret"]
        cookies_before = tc.cookie_file.read_bytes()
        query = dict(material["item"]["attributes"])

        malformed = b"not-valid-key-material!!"
        bus.set_item_secret(query, malformed)
        _run_keyring_status(tc, bus, cookies, passphrase=None, expect_ok=False)
        if bus.items_snapshot()[0]["secret"] != malformed:
            raise AssertionError("malformed key failure rewrote the keyring entry")
        if tc.cookie_file.read_bytes() != cookies_before:
            raise AssertionError("malformed key failure modified sealed session")

        if tc.is_native:
            wrong = base64.b64encode(os.urandom(32))
            original_key = material["native_key"]
            if base64.b64decode(wrong) == original_key:
                raise AssertionError("synthetic wrong key matched original key")
        else:
            while True:
                candidate = base64.urlsafe_b64encode(os.urandom(32))
                if candidate != original_secret:
                    wrong = candidate
                    break
        bus.set_item_secret(query, wrong)
        _run_keyring_status(tc, bus, cookies, passphrase=None, expect_ok=False)
        if bus.items_snapshot()[0]["secret"] != wrong:
            raise AssertionError("wrong key failure rewrote the keyring entry")
        if tc.cookie_file.read_bytes() != cookies_before:
            raise AssertionError("wrong key failure modified sealed session")

        bus.set_item_secret(query, original_secret)
        _run_keyring_status(tc, bus, cookies, passphrase=None, expect_ok=True)
        if len(bus.items_snapshot()) != 1:
            raise AssertionError("keyring recovery changed entry count")
        if bus.handler_errors():
            raise AssertionError("private Secret Service reported internal fixture errors")
        assert_no_secret_tree(tc.config, secrets)
        _assert_config_private(tc, secrets)
    return {"wrong_key_rejected": True, "malformed_key_rejected": True}


@case(
    "AUTH18-keyring-missing-entry-decrypt-does-not-create",
    "missing keyring entry fails decrypt without creating and seals on next import",
    "AUTH-18",
    "AUTH-19",
)
def keyring_missing_entry_decrypt_does_not_create(tc: TargetCase) -> dict[str, Any]:
    first = synthetic_cookies("KR5A")
    second = synthetic_cookies("KR5B")
    secrets = synthetic_secret_map({**first, **second})
    with PrivateSecretService() as bus:
        _run_keyring_import(tc, bus, first, passphrase=None)
        material1 = _assert_keyring_item(tc, bus)
        _assert_keyring_session(tc, material1, first)
        cookies_before = tc.cookie_file.read_bytes()
        if bus.delete_items() != 1:
            raise AssertionError("keyring fixture failed to remove the entry")

        _run_keyring_status(tc, bus, first, passphrase=None, expect_ok=False)
        if bus.items_snapshot():
            raise AssertionError("decrypt after missing entry auto-created a keyring entry")
        if tc.cookie_file.read_bytes() != cookies_before:
            raise AssertionError("missing keyring entry modified sealed session")

        _run_keyring_import(tc, bus, second, passphrase=None)
        material2 = _assert_keyring_item(tc, bus)
        _assert_keyring_session(tc, material2, second)
        if material2["item"]["secret"] == material1["item"]["secret"]:
            raise AssertionError("new keyring entry unexpectedly reused deleted key")
        _run_keyring_status(tc, bus, second, passphrase=None, expect_ok=True)
        if bus.handler_errors():
            raise AssertionError("private Secret Service reported internal fixture errors")
        assert_no_secret_tree(tc.config, secrets)
        _assert_config_private(tc, secrets)
    return {"missing_entry_no_create": True, "keyring_items": 1}
