"""Single-root educational PKI with strict local identity and status checks."""
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from flask import current_app
from sqlalchemy import update
from .extensions import db
from .models import Certificate, CertificateRevocation, IssuerApproval
from .crypto import evidence
from .crypto.primitives import keypair, protect, unlock, PSS

def vault(folder, name):
    return Path(current_app.instance_path) / folder / name

def private_write(path, data):
    import os
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
    except OSError:
        path.unlink(missing_ok=True)
        raise

def ca_certificate():
    return x509.load_pem_x509_certificate(vault('ca', 'certificate.pem').read_bytes())

def init_ca():
    path = vault('ca', 'private.pem')
    if path.exists() or vault('ca', 'certificate.pem').exists():
        raise ValueError('CA already exists; refusing replacement')
    key = keypair()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'CertiVault Educational Root CA')])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
            .not_valid_after(now+timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .sign(key, hashes.SHA256(), rsa_padding=PSS))
    private_write(path, protect(key, current_app.config['CA_PASSPHRASE']))
    private_write(vault('ca', 'certificate.pem'), cert.public_bytes(serialization.Encoding.PEM))

def issue(user, password):
    ca = ca_certificate()
    key = keypair()
    ca_key = unlock(vault('ca', 'private.pem').read_bytes(), current_app.config['CA_PASSPHRASE'])
    now = datetime.now(timezone.utc)
    if not ca.not_valid_before_utc <= now < ca.not_valid_after_utc:
        raise ValueError('CA validity ended')
    attributes = [x509.NameAttribute(NameOID.COMMON_NAME, user.username),
                  x509.NameAttribute(NameOID.USER_ID, str(user.id))]
    approval = db.session.get(IssuerApproval, user.id)
    if approval:
        attributes += [x509.NameAttribute(NameOID.TITLE, approval.role),
                       x509.NameAttribute(NameOID.SERIAL_NUMBER, approval.grant_id)]
    subject = x509.Name(attributes)
    csr = (x509.CertificateSigningRequestBuilder().subject_name(subject)
           .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(user.email)]), False)
           .sign(key, hashes.SHA256(), rsa_padding=PSS))
    if not csr.is_signature_valid:
        raise ValueError('Invalid CSR')
    cert = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca.subject)
            .public_key(csr.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(minutes=1)).not_valid_after(min(now+timedelta(days=365), ca.not_valid_after_utc))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
            .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(user.email)]), False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), False)
            .sign(ca_key, hashes.SHA256(), rsa_padding=PSS))
    name = secrets.token_hex(24) + '.pem'
    record = Certificate(user_id=user.id, pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
                         serial=str(cert.serial_number), fingerprint=cert.fingerprint(hashes.SHA256()).hex(), key_file=name)
    db.session.add(record)
    db.session.flush()
    private_write(vault('key_vault', name), protect(key, password))
    return record

def latest(user_id):
    return db.session.scalar(db.select(Certificate).where(Certificate.user_id == user_id).order_by(Certificate.id.desc()))

def validate(pem, expected_user=None):
    return _validate(pem, expected_user, 'current')


def validate_for_verification(pem, expected_user=None):
    return _validate(pem, expected_user, 'verify')


def renewal_allowed(record, user_id):
    return _validate(record.pem, user_id, 'renew') == 'VALID'


def _validate(pem, expected_user, operation):
    try:
        cert = x509.load_pem_x509_certificate(pem.encode() if isinstance(pem, str) else pem)
        ca = ca_certificate()
        if cert.issuer != ca.subject:
            return 'UNTRUSTED ISSUER'
        try:
            cert.verify_directly_issued_by(ca)
        except (InvalidSignature, ValueError, TypeError):
            return 'INVALID SIGNATURE'
        now = datetime.now(timezone.utc)
        if not ca.not_valid_before_utc <= now < ca.not_valid_after_utc:
            return 'UNTRUSTED ISSUER'
        if now < cert.not_valid_before_utc:
            return 'INVALID CERTIFICATE'
        record = db.session.scalar(db.select(Certificate).where(Certificate.fingerprint == cert.fingerprint(hashes.SHA256()).hex()))
        if record is None:
            return 'IDENTITY MISMATCH'
        if expected_user is not None and record.user_id != expected_user:
            return 'IDENTITY MISMATCH'
        if cert.subject.get_attributes_for_oid(NameOID.USER_ID)[0].value != str(record.user_id):
            return 'IDENTITY MISMATCH'
        if cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value != record.user.username:
            return 'IDENTITY MISMATCH'
        if cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.RFC822Name) != [record.user.email]:
            return 'IDENTITY MISMATCH'
        if record.revocation:
            return 'REVOKED'
        evidence.check_profile(cert)
        expired = now >= cert.not_valid_after_utc
        if operation == 'archive':
            # The first cutoff wins. Expiry must never hide a compromise revocation.
            cutoff = cert.not_valid_after_utc
            if record.retired_at:
                cutoff = min(cutoff, record.retired_at.replace(tzinfo=timezone.utc))
            if now >= cutoff + timedelta(days=max(0, current_app.config['ARCHIVE_DAYS'])):
                return 'ARCHIVE CLOSED'
        elif expired and operation != 'renew':
            return 'EXPIRED'
        elif record.retired_at and operation != 'verify':
            return 'SUPERSEDED'
        return 'VALID'
    except (IndexError, *evidence.PARSE_ERRORS):
        return 'INVALID CERTIFICATE'


def require_package_key(package, user_id):
    """Archive policy applies only to the recipient's original package certificate."""
    record = package.certificate
    if (package.recipient_id != user_id or record.user_id != user_id
            or package.certificate_id != record.id or _validate(record.pem, user_id, 'archive') != 'VALID'):
        raise ValueError('Archive access denied')
    parsed = x509.load_pem_x509_certificate(record.pem.encode())
    created = package.created.replace(tzinfo=timezone.utc)
    if (not parsed.not_valid_before_utc <= created < parsed.not_valid_after_utc
            or (record.retired_at and package.created > record.retired_at)
            or evidence.fingerprint(parsed) != record.fingerprint):
        raise ValueError('Package outside certificate usage period')


def allows_purpose(record, purpose):
    if purpose not in evidence.ROLES:
        return False
    if purpose == 'PERSONAL':
        return True
    approval = db.session.get(IssuerApproval, record.user_id, populate_existing=True)
    cert = x509.load_pem_x509_certificate(record.pem.encode())
    return bool(approval and evidence.ROLES.get(purpose) == approval.role
                and evidence.issuer_claim(cert) == (approval.role, approval.grant_id))


def days_remaining(record):
    expiry = x509.load_pem_x509_certificate(record.pem.encode()).not_valid_after_utc
    return (expiry.date() - datetime.now(timezone.utc).date()).days


def reserve_current(record, user_id):
    """Serialize new cryptographic writes with retirement, revocation and issuer decisions on SQLite."""
    if record is None:
        raise ValueError('No certificate')
    changed = db.session.execute(update(Certificate).where(
        Certificate.id == record.id, Certificate.user_id == user_id,
        Certificate.retired_at.is_(None),
        ~Certificate.id.in_(db.select(CertificateRevocation.certificate_id)),
    ).values(id=Certificate.id)).rowcount
    if changed != 1:
        raise ValueError('Certificate changed')
    return require_valid(record, user_id)


def require_valid(record, user_id):
    if record is None:
        raise ValueError('No certificate')
    result = validate(record.pem, user_id)
    if result != 'VALID':
        raise ValueError('Certificate rejected: ' + result)
    return x509.load_pem_x509_certificate(record.pem.encode())

def user_key(record, password):
    key = unlock(vault('key_vault', record.key_file).read_bytes(), password)
    cert = x509.load_pem_x509_certificate(record.pem.encode())
    if key.public_key().public_numbers() != cert.public_key().public_numbers():
        raise ValueError('Key does not match certificate')
    return key
