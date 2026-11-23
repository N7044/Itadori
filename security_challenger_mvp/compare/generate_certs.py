import os
from pathlib import Path
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

cert_dir = Path("D:/Downloads/security_challenger_mvp_starter/security_challenger_mvp/compare/targets/certs")
cert_dir.mkdir(parents=True, exist_ok=True)

# 1. Generate Root CA
ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Compare Test Root CA")])
now = datetime.now(timezone.utc)
ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
ca_cert = (
    x509.CertificateBuilder()
    .subject_name(ca_name)
    .issuer_name(ca_name)
    .public_key(ca_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - timedelta(days=1))
    .not_valid_after(now + timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .add_extension(ca_ski, critical=False)
    .add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    )
    .sign(ca_key, hashes.SHA256())
)

(cert_dir / "ca_cert.pem").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
(cert_dir / "ca_key.pem").write_bytes(
    ca_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
)

def make_leaf(name: str, hostnames: list[str], expired: bool = False):
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostnames[0])])
    nb = now - timedelta(days=30) if expired else now - timedelta(days=1)
    na = now - timedelta(days=1) if expired else now + timedelta(days=90)
    
    san_list = [x509.DNSName(h) for h in hostnames]
    leaf_ski = x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key())
    leaf_aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key())
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(x509.SubjectAlternativeName(san_list), critical=False)
        .add_extension(leaf_ski, critical=False)
        .add_extension(leaf_aki, critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    (cert_dir / f"{name}_cert.pem").write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    (cert_dir / f"{name}_key.pem").write_bytes(
        leaf_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

make_leaf("safe", ["safe.lab.test", "localhost", "127.0.0.1"])
make_leaf("bad_valid", ["bad.lab.test", "localhost", "127.0.0.1"])
make_leaf("bad_expired", ["bad.lab.test", "localhost", "127.0.0.1"], expired=True)
print("Certificates generated successfully in compare/targets/certs/")
