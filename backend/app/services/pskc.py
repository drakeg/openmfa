"""Parse RFC 6030 PSKC token seed files (plain or pre-shared-key encrypted)."""
import base64
import hashlib
import hmac
from xml.etree.ElementTree import ParseError

import defusedxml.ElementTree as ET
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class PskcError(Exception):
    pass


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _find(el, *path):
    cur = el
    for name in path:
        if cur is None:
            return None
        cur = next((c for c in cur if _local(c.tag) == name), None)
    return cur


def _text(el, *path) -> str:
    e = _find(el, *path)
    return (e.text or "").strip() if e is not None else ""


def _decrypt(enc_el, key: bytes | None, mac_key: bytes | None, mac_b64: str) -> bytes:
    if key is None:
        raise PskcError("File is encrypted; enter the pre-shared key (hex) from the vendor")
    method = _find(enc_el, "EncryptionMethod")
    alg = method.get("Algorithm", "") if method is not None else ""
    data = base64.b64decode(_text(enc_el, "CipherData", "CipherValue"))
    if mac_key is not None and mac_b64:
        if not hmac.compare_digest(hmac.new(mac_key, data, hashlib.sha1).digest(), base64.b64decode(mac_b64)):
            raise PskcError("MAC check failed: wrong pre-shared key?")
    if "aes" in alg and "cbc" in alg:
        iv, ct = data[:16], data[16:]
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        raw = dec.update(ct) + dec.finalize()
        unp = padding.PKCS7(128).unpadder()
        try:
            return unp.update(raw) + unp.finalize()
        except ValueError as e:
            raise PskcError("Decryption failed: wrong pre-shared key?") from e
    raise PskcError(f"Unsupported encryption algorithm {alg}")


def parse(xml_bytes: bytes, psk_hex: str = "") -> list[dict]:
    """Return a list of {serial, secret_hex, type, digits, period, counter, model}."""
    try:
        root = ET.fromstring(xml_bytes)
    except (ParseError, ValueError) as e:
        raise PskcError(f"Not valid XML: {e}") from e
    if _local(root.tag) != "KeyContainer":
        raise PskcError("Not a PSKC KeyContainer")
    key = bytes.fromhex(psk_hex.strip()) if psk_hex.strip() else None
    mac_key = None
    mac_method = _find(root, "MACMethod")
    if mac_method is not None and key is not None:
        mk = _find(mac_method, "MACKey")
        if mk is not None:
            mac_key = _decrypt(mk, key, None, "")
    out = []
    for kp in (c for c in root if _local(c.tag) == "KeyPackage"):
        k = _find(kp, "Key")
        if k is None:
            continue
        alg = k.get("Algorithm", "").lower()
        typ = "totp" if "totp" in alg else "hotp" if "hotp" in alg else ""
        if not typ:
            continue
        serial = _text(kp, "DeviceInfo", "SerialNo") or k.get("Id", "")
        secret_el = _find(k, "Data", "Secret")
        if secret_el is None:
            raise PskcError(f"{serial}: no secret")
        plain = _text(secret_el, "PlainValue")
        if plain:
            secret = base64.b64decode(plain)
        else:
            enc = _find(secret_el, "EncryptedValue")
            if enc is None:
                raise PskcError(f"{serial}: no secret value")
            secret = _decrypt(enc, key, mac_key, _text(secret_el, "ValueMAC"))
        rf = _find(k, "AlgorithmParameters", "ResponseFormat")
        out.append({
            "serial": serial.upper(),
            "secret_hex": secret.hex(),
            "type": typ,
            "digits": int(rf.get("Length", "6")) if rf is not None else 6,
            "period": int(_text(k, "Data", "TimeInterval", "PlainValue") or 30),
            "counter": int(_text(k, "Data", "Counter", "PlainValue") or 0),
            "model": _text(kp, "DeviceInfo", "Model") or _text(kp, "DeviceInfo", "Manufacturer"),
        })
    if not out:
        raise PskcError("No HOTP/TOTP keys found in the file")
    return out
