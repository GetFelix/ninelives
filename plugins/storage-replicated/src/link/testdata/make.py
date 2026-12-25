"""Writes this directory's test certificates: a storage root with an
intermediate and leaves for node-a and node-b, and another root's leaf
that also names node-a. Valid from 2026 for thirty years. Run with
python3 and the cryptography package; the tests read the files it writes.
"""
import datetime
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HERE = pathlib.Path(__file__).parent
START = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
END = START + datetime.timedelta(days=365 * 30)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def cert(subject, key, issuer, issuer_key, ca, dns=None):
    b = (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(name(issuer))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(START)
        .not_valid_after(END)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    )
    if ca:
        b = b.add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
    else:
        b = b.add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False),
            critical=True,
        )
        b = b.add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
        b = b.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False
        )
    return b.sign(issuer_key, hashes.SHA256())


def pem(c):
    return c.public_bytes(serialization.Encoding.PEM)


def key_pem(k):
    return k.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def tree(prefix, leaves):
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = cert(f"{prefix} root", root_key, f"{prefix} root", root_key, True)
    inter_key = ec.generate_private_key(ec.SECP256R1())
    inter = cert(f"{prefix} intermediate", inter_key, f"{prefix} root", root_key, True)
    (HERE / f"{prefix}-root.pem").write_bytes(pem(root))
    for file, node in leaves:
        k = ec.generate_private_key(ec.SECP256R1())
        leaf = cert(node, k, f"{prefix} intermediate", inter_key, False, node)
        (HERE / f"{file}.pem").write_bytes(pem(leaf) + pem(inter))
        (HERE / f"{file}.key").write_bytes(key_pem(k))


tree("storage", [("node-a", "node-a"), ("node-b", "node-b")])
tree("other", [("stranger-a", "node-a")])
