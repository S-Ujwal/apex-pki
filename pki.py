from pathlib import Path
import os
from datetime import datetime, timedelta, timezone
import ipaddress
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.getenv("PKI_DATA_DIR", str(ROOT / "data"))).resolve()
CERTS = DATA / "certs"
CA_CERT = DATA / "sandbox-ca.pem"
CA_KEY = DATA / "sandbox-ca.key"

def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

def ensure_ca():
    DATA.mkdir(exist_ok=True); CERTS.mkdir(exist_ok=True)
    if CA_CERT.exists() and CA_KEY.exists():
        key = serialization.load_pem_private_key(CA_KEY.read_bytes(), password=None)
        cert = x509.load_pem_x509_certificate(CA_CERT.read_bytes())
        return key, cert
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    now = datetime.now(timezone.utc)
    name = _name("PS2 Local Sandbox Root CA")
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
            key_encipherment=False, data_encipherment=False, key_agreement=False,
            key_cert_sign=True, crl_sign=True, encipher_only=None, decipher_only=None), critical=True)
        .sign(key, hashes.SHA256()))
    CA_KEY.write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    CA_CERT.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key, cert

def issue_cert(hostname, days=365, bits=2048, mismatch=False, expired=False, issuer_key=None, issuer_cert=None):
    ca_key, ca_cert = ensure_ca()
    issuer_key = issuer_key or ca_key
    issuer_cert = issuer_cert or ca_cert
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=400) if expired else now - timedelta(minutes=5)
    end = now - timedelta(days=1) if expired else now + timedelta(days=days)
    san_host = "wrong.demo.local" if mismatch else hostname
    subject = _name(hostname)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_cert.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(start).not_valid_after(end)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(san_host)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(issuer_key, hashes.SHA256()))
    token = cert.serial_number
    cert_path = CERTS / f"{token}.pem"
    key_path = CERTS / f"{token}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert, str(cert_path), str(key_path)

def load_cert(path):
    return x509.load_pem_x509_certificate(Path(path).read_bytes())

def metadata(cert):
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    pub = cert.public_key()
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "sans": sans,
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "days_remaining": (cert.not_valid_after_utc - datetime.now(timezone.utc)).days,
        "key_type": type(pub).__name__.replace("PublicKey", ""),
        "key_bits": getattr(pub, "key_size", None),
        "signature": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown",
        "serial": str(cert.serial_number),
        "self_signed": cert.subject == cert.issuer,
    }
