"""--ca-file: the subject's TLS trusts exactly the named roots.

Path's client never reads the environment (``trust_env=False``), so behind
a TLS-intercepting egress, or in front of a private CA, the default roots
refuse the subject before it is reached. The fix is a named file, never an
inherited variable, and the bundle records which file by its sha256.

These run a real HTTPS server on loopback with a throwaway CA, because a
mock transport never performs a handshake and could not fail one.
"""

import datetime
import hashlib
import ipaddress
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from nandatown.a2a_adapter import build_agent_card
from nandatown.a2a_transport import a2a_client, read_json
from nandatown.bundle import load_bundle, verify_bundle
from nandatown.path_runner import run_path_test


def _ca_and_leaf(tmp_path):
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "path test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(1)
          .not_valid_before(now - datetime.timedelta(minutes=5))
          .not_valid_after(now + datetime.timedelta(hours=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                       content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False,
                                       encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
            .issuer_name(ca_name).public_key(leaf_key.public_key()).serial_number(2)
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            # Python 3.13 verifies strictly (VERIFY_X509_STRICT): the key identifiers are required.
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                           critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    ca_pem = tmp_path / "ca.pem"
    ca_pem.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    chain = tmp_path / "leaf.pem"
    chain.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key = tmp_path / "leaf.key"
    key.write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return str(ca_pem), str(chain), str(key)


@pytest.fixture
def tls_subject(tmp_path):
    ca_pem, chain, key = _ca_and_leaf(tmp_path)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps(build_agent_card(base)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(chain, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    base = f"https://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield base, ca_pem
    finally:
        server.shutdown()
        server.server_close()


def _card(base, ca_file):
    with a2a_client(base, None, 5.0, ca_file=ca_file) as client:
        return read_json(client, "GET", "/.well-known/agent-card.json",
                         max_response_bytes=65536, timeout_seconds=5.0)


def test_the_default_roots_refuse_a_subject_signed_by_an_unknown_ca(tls_subject):
    base, _ = tls_subject
    with pytest.raises(ValueError, match="a2a_transport_error"):
        _card(base, None)


def test_the_named_ca_file_is_trusted(tls_subject):
    base, ca_pem = tls_subject
    assert _card(base, ca_pem)["url"].startswith(base)


def test_a_ca_file_does_not_apply_to_an_injected_client():
    with httpx.Client() as injected, pytest.raises(ValueError):
        with a2a_client("https://example.invalid", injected, 5.0,
                        ca_file="/nonexistent.pem"):
            pass


def test_the_bundle_records_which_roots_were_trusted(tls_subject, tmp_path):
    base, ca_pem = tls_subject
    out = tmp_path / "out"
    bundle_dir, result = run_path_test(base + "/", str(out),
                                       profile_ref="a2a-answer@0.1",
                                       subject_ca_file=ca_pem)
    card_stage = next(s for s in result.stages if s.name == "agent_card_retrieval")
    assert card_stage.status == "passed", card_stage.note
    events = load_bundle(str(bundle_dir))["events"]
    roots = [e for e in events if e.kind == "subject_trust_roots"]
    with open(ca_pem, "rb") as f:
        expected = hashlib.sha256(f.read()).hexdigest()
    assert [e.detail for e in roots] == [{"source": "ca_file", "sha256": expected}]
    assert verify_bundle(str(bundle_dir)) == []

    _, without = run_path_test(base + "/", str(out), profile_ref="a2a-answer@0.1")
    refused = next(s for s in without.stages if s.name == "agent_card_retrieval")
    assert refused.status == "failed"
