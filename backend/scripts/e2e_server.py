"""Throwaway OpenMFA server for the Playwright browser tests (frontend/e2e).

    OPENMFA_E2E_DIR=frontend/e2e/.run OPENMFA_E2E_PORT=8765 python backend/scripts/e2e_server.py

It never uses a real database: it builds a fresh SQLite file, throwaway certificates and random secrets under OPENMFA_E2E_DIR, seeds
what the browser tests need, starts the LDAP proxy and a local HTTPS receiver for back-channel logout, writes fixtures.json and then
serves the API with uvicorn. Nothing here is meant for production.
"""
import base64
import ipaddress
import json
import os
import secrets
import shutil
import socket
import ssl
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "127.0.0.1"
USERS = ("light", "dark", "mobile-light", "mobile-dark")


def _die(msg: str) -> None:
    print(f"e2e_server: {msg}", file=sys.stderr)
    sys.exit(2)


def _prepare_dir() -> Path:
    raw = os.environ.get("OPENMFA_E2E_DIR", "").strip()
    if not raw:
        _die("OPENMFA_E2E_DIR is required (a scratch directory named .run). Refusing to run.")
    d = Path(raw).resolve()
    if d.name != ".run":
        _die(f"OPENMFA_E2E_DIR must end in '.run' so that it is safe to recreate (got {d}).")
    if not os.environ.get("OPENMFA_E2E_PORT", "").isdigit():
        _die("OPENMFA_E2E_PORT is required (the API port).")
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    return d


def _set_env(d: Path) -> None:
    env = os.environ
    for k in [k for k in env if k.startswith("OPENMFA_") and k not in ("OPENMFA_E2E_DIR", "OPENMFA_E2E_PORT")]:
        del env[k]  # never inherit a real configuration (database URL, keys)
    env["OPENMFA_DATABASE_URL"] = f"sqlite:///{d / 'e2e.db'}"
    env["OPENMFA_SECRET_KEY"] = secrets.token_urlsafe(36)
    env["OPENMFA_RADIUS_API_KEY"] = secrets.token_urlsafe(24)
    env["OPENMFA_ADMIN_PASSWORD"] = secrets.token_urlsafe(18)
    env["OPENMFA_PUBLIC_URL"] = "http://127.0.0.1:4173"
    env["OPENMFA_TRUSTED_PROXIES"] = "127.0.0.1,::1"
    env["OPENMFA_BACKCHANNEL_ALLOW_PRIVATE"] = "false"
    env["OPENMFA_BACKCHANNEL_CA_FILE"] = str(d / "ca.pem")


# ---------------- certificates (cryptography only; nothing is reused outside this run) ----------------

def _certs(d: Path) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID

    now = datetime.now(timezone.utc)

    def name(cn: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def pem(cert: x509.Certificate) -> str:
        return cert.public_bytes(serialization.Encoding.PEM).decode()

    def key_pem(key) -> bytes:
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (x509.CertificateBuilder().subject_name(name("OpenMFA e2e CA")).issuer_name(name("OpenMFA e2e CA")).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=2))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    (d / "ca.pem").write_text(pem(ca))

    rp_key = ec.generate_private_key(ec.SECP256R1())
    rp = (x509.CertificateBuilder().subject_name(name("rp-ok.e2e.test")).issuer_name(ca.subject).public_key(rp_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=1))
          .add_extension(x509.SubjectAlternativeName([x509.DNSName("rp-ok.e2e.test"), x509.IPAddress(ipaddress.ip_address(HOST))]), critical=False)
          .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    (d / "rp.crt").write_text(pem(rp))
    (d / "rp.key").write_bytes(key_pem(rp_key))

    def self_signed(cn: str, key, *, expired: bool = False) -> str:
        start, end = (now - timedelta(days=30), now - timedelta(days=1)) if expired else (now - timedelta(hours=1), now + timedelta(days=365))
        cert = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name(cn)).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
                .sign(key, hashes.SHA256()))
        return pem(cert)

    out = {
        "sign": self_signed("sp-sign.e2e.test", rsa.generate_private_key(public_exponent=65537, key_size=2048)),
        "enc": self_signed("sp-enc.e2e.test", rsa.generate_private_key(public_exponent=65537, key_size=2048)),
        "ec": self_signed("sp-ec.e2e.test", ec.generate_private_key(ec.SECP256R1())),
        "expired": self_signed("sp-expired.e2e.test", rsa.generate_private_key(public_exponent=65537, key_size=2048), expired=True),
    }

    def b64(p: str) -> str:
        return base64.b64encode(x509.load_pem_x509_certificate(p.encode()).public_bytes(serialization.Encoding.DER)).decode()

    ent = f"https://sp-meta.e2e.test/{secrets.token_hex(6)}"
    out["metadata"] = (
        '<?xml version="1.0"?>\n'
        '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" '
        f'entityID="{ent}">\n'
        '  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">\n'
        f'    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{b64(out["sign"])}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>\n'
        f'    <md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{b64(out["enc"])}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>\n'
        '    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp-meta.e2e.test/acs" index="0" isDefault="true"/>\n'
        '  </md:SPSSODescriptor>\n'
        '</md:EntityDescriptor>\n')
    (d / "sp-sign.pem").write_text(out["sign"])
    (d / "sp-enc.pem").write_text(out["enc"])
    (d / "sp-ec.pem").write_text(out["ec"])
    (d / "sp-expired.pem").write_text(out["expired"])
    (d / "sp-metadata.xml").write_text(out["metadata"])
    return out


# ---------------- back-channel logout receiver ----------------

def _receiver(d: Path) -> int:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
            self.send_response(200 if self.path == "/bcl" else 404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, request, client_address):
            pass

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(d / "rp.crt"), str(d / "rp.key"))
    httpd = Server((HOST, 0), Handler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd.server_address[1]


def _closed_port() -> int:
    s = socket.socket()
    s.bind((HOST, 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main() -> None:
    d = _prepare_dir()
    _set_env(d)
    certs = _certs(d)

    import pyotp
    import uvicorn
    from sqlalchemy import select

    from app import main as app_main
    from app import models as m
    from app.db import SessionLocal
    from app.ldap_proxy import ProxyConfig, run_in_thread
    from app.security import encrypt, hash_password, lookup_hash
    from app.services import backchannel, saml

    app_main.bootstrap()

    staff_password = secrets.token_urlsafe(18)
    staff_totp = pyotp.random_base32()
    users: dict[str, dict] = {}
    with SessionLocal() as db:
        db.add(m.StaffUser(username="e2e-admin", display_name="E2E Admin", email="e2e-admin@example.com", role="superadmin",
                           password_hash=hash_password(staff_password), totp_secret_enc=encrypt(staff_totp), mfa_enrolled=True,
                           must_change_password=False))
        db.add(m.Directory(name="E2E LDAP", kind="ldap", url="ldap://127.0.0.1:1", enabled=False, base_dn="dc=example,dc=com"))
        db.add(m.Group(name="E2E Group"))
        db.flush()
        for k in USERS:
            username = f"e2e-{k}"
            password = secrets.token_urlsafe(16)
            code = f"{secrets.randbelow(90_000_000) + 10_000_000}"
            u = m.User(username=username, display_name=f"E2E {k}", email=f"{username}@example.com", password_hash=hash_password(password))
            db.add(u)
            db.flush()
            db.add(m.Credential(user_id=u.id, type=m.CRED_TOTP, serial=f"E2E-{k}", name="Authenticator app", status="active",
                                secret_enc=encrypt(pyotp.random_base32())))
            db.add(m.TempCode(user_id=u.id, code_hash=lookup_hash(code), expires_at=m.utcnow() + timedelta(days=1), uses_remaining=1000,
                              issued_by="e2e", reason="browser tests"))
            users[k] = {"username": username, "password": password, "code": code}
        enc = m.SamlApp(name="E2E Encrypted", entity_id="https://sp-enc.e2e.test", acs_url="https://sp-enc.e2e.test/acs", nameid_format="email",
                        encrypt_assertions=True, sp_cert=saml.load_cert(certs["sign"]), sp_encryption_cert=saml.load_cert(certs["enc"]))
        expired = m.SamlApp(name="E2E Expired Encryption", entity_id="https://sp-expired.e2e.test", acs_url="https://sp-expired.e2e.test/acs",
                            nameid_format="email", encrypt_assertions=True, sp_cert=saml.load_cert(certs["sign"]),
                            sp_encryption_cert=saml.load_cert(certs["expired"]))  # written straight to the DB, bypassing admin validation
        db.add_all([enc, expired])
        db.commit()
        saml_ids = {"encrypted_id": enc.id, "expired_id": expired.id}
        assert db.scalar(select(m.StaffUser.id).where(m.StaffUser.username == "e2e-admin")) is not None

    # Back-channel harness: one attempt only, and *.e2e.test names resolve to this machine (the validation still runs).
    backchannel.MAX_ATTEMPTS = 1
    real_resolve = backchannel.resolve
    backchannel.resolve = lambda host, port: [HOST] if host.lower().endswith(".e2e.test") else real_resolve(host, port)
    ok_port, down_port = _receiver(d), _closed_port()

    proxy = run_in_thread(ProxyConfig(host=HOST, ldap_port=0, ldaps_port=None, heartbeat_seconds=5))

    fixtures = {
        "staff": {"username": "e2e-admin", "password": staff_password, "totp_secret": staff_totp},
        "users": users,
        "certs": certs,
        "saml": saml_ids,
        "backchannel": {"ok_uri": f"https://rp-ok.e2e.test:{ok_port}/bcl", "down_uri": f"https://rp-down.e2e.test:{down_port}/bcl"},
        "ldap": {"port": proxy.ports["ldap"]},
    }
    tmp = d / "fixtures.json.tmp"
    tmp.write_text(json.dumps(fixtures))
    os.chmod(tmp, 0o600)
    tmp.replace(d / "fixtures.json")

    try:
        uvicorn.run(app_main.app, host=HOST, port=int(os.environ["OPENMFA_E2E_PORT"]), log_level="warning")
    finally:
        proxy.stop()


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    main()
