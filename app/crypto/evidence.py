"""Portable CertiVault verification. Run this file with primitives.py and cryptography."""
import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, SignatureAlgorithmOID

if __package__:
    from .primitives import b64, canonical, digest, unb64, verify
else:
    from primitives import b64, canonical, digest, unb64, verify

ALGORITHM = 'RSA-PSS-SHA256-salt32'
DOMAIN = b'CertiVault document manifest v2\x00'
MAX_EVIDENCE = 65536
ROLES = {'PERSONAL': None, 'TRANSCRIPT': 'REGISTRAR', 'RECOMMENDATION': 'LECTURER'}
FIELDS = {'version', 'algorithm', 'digest', 'signer', 'signed_at', 'fingerprint', 'purpose'}
PARSE_ERRORS = (ValueError, TypeError, KeyError, RecursionError, OverflowError,
                UnsupportedAlgorithm, x509.ExtensionNotFound, x509.DuplicateExtension,
                x509.UnsupportedGeneralNameType)


def fingerprint(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def claim(cert, attribute):
    values = cert.subject.get_attributes_for_oid(attribute)
    if len(values) != 1:
        raise ValueError('Expected one subject claim')
    return values[0].value


def issuer_claim(cert):
    """The CA binds both the role and the exact administrative grant to the leaf."""
    if not cert.subject.get_attributes_for_oid(NameOID.TITLE):
        return None, None
    return claim(cert, NameOID.TITLE), claim(cert, NameOID.SERIAL_NUMBER)


def manifest_for(data, cert, purpose, created):
    return dict(version=2, algorithm=ALGORITHM, digest=digest(data),
                signer=claim(cert, NameOID.COMMON_NAME), fingerprint=fingerprint(cert),
                purpose=purpose, signed_at=created.isoformat(timespec='microseconds') + 'Z')


def signed_bytes(manifest):
    return DOMAIN + canonical(manifest)


def envelope(record):
    common = dict(signature=b64(record.signature), certificate=record.certificate.pem)
    if getattr(record, 'manifest', None) is not None:
        return dict(common, version=2, manifest=json.loads(record.manifest))
    return dict(common, version=1, algorithm=ALGORITHM, digest=record.digest,
                signer=record.certificate.user.username, signed_at=record.created.isoformat())


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('Duplicate JSON member')
    return result


def parse(raw):
    if len(raw) > MAX_EVIDENCE:
        raise ValueError('Oversize evidence')
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_fields)
    if type(obj) is not dict or type(obj.get('version')) is not int:
        raise ValueError('Invalid version')
    version = obj['version']
    common = {'version', 'signature', 'certificate'}
    if version == 2 and set(obj) == common | {'manifest'}:
        fields = obj['manifest']
        if type(fields) is not dict or set(fields) != FIELDS or type(fields['version']) is not int or fields['version'] != 2:
            raise ValueError('Invalid manifest')
        if not all(isinstance(fields[k], str) for k in FIELDS - {'version'}):
            raise ValueError('Invalid field type')
        if fields['purpose'] not in ROLES or not re.fullmatch('[0-9a-f]{64}', fields['fingerprint']):
            raise ValueError('Invalid purpose or fingerprint')
        datetime.strptime(fields['signed_at'], '%Y-%m-%dT%H:%M:%S.%fZ')
    elif version == 1 and set(obj) == common | {'algorithm', 'signer', 'digest', 'signed_at'}:
        fields = obj
        if not all(isinstance(obj[k], str) for k in obj.keys() - {'version'}):
            raise ValueError('Invalid legacy fields')
    else:
        raise ValueError('Unsupported evidence')
    if fields['algorithm'] != ALGORITHM or not re.fullmatch('[0-9a-f]{64}', fields['digest']):
        raise ValueError('Invalid algorithm or digest')
    if not isinstance(obj['certificate'], str) or not isinstance(obj['signature'], str):
        raise ValueError('Invalid evidence')
    signature = unb64(obj['signature'])
    if len(signature) != 384 or b64(signature) != obj['signature']:
        raise ValueError('Invalid signature encoding')
    return obj


def one_certificate(raw):
    certs = x509.load_pem_x509_certificates(raw)
    if len(certs) != 1:
        raise ValueError('Expected one certificate')
    return certs[0]


def check_profile(cert):
    key = cert.public_key()
    constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    accepted = {x509.ExtensionOID.BASIC_CONSTRAINTS, x509.ExtensionOID.KEY_USAGE}
    if (constraints.value.ca or not constraints.critical or not usage.critical
            or not usage.value.digital_signature or not usage.value.key_encipherment
            or usage.value.key_cert_sign or ExtendedKeyUsageOID.CLIENT_AUTH not in eku
            or any(e.critical and e.oid not in accepted for e in cert.extensions)
            or not isinstance(key, rsa.RSAPublicKey) or key.key_size != 3072
            or key.public_numbers().e != 65537
            or cert.signature_algorithm_oid != SignatureAlgorithmOID.RSASSA_PSS
            or not isinstance(cert.signature_hash_algorithm, hashes.SHA256)):
        raise ValueError('Invalid certificate profile')


def verify_content(payload, data, cert, expected):
    """Call after validating the chain. v1 labels never grant institutional authority."""
    signer = claim(cert, NameOID.COMMON_NAME)
    if signer != expected:
        return 'SIGNER MISMATCH'
    fields = payload.get('manifest', payload)
    if fields['signer'] != signer:
        return 'SIGNER MISMATCH'
    message = data
    if payload['version'] == 2:
        if fields['fingerprint'] != fingerprint(cert):
            return 'CERTIFICATE MISMATCH'
        role = ROLES[fields['purpose']]
        if role and issuer_claim(cert)[0] != role:
            return 'ISSUER MISMATCH'
        message = signed_bytes(fields)
    try:
        verify(cert.public_key(), unb64(payload['signature']), message)
    except InvalidSignature:
        if payload['version'] == 1 and fields['digest'] != digest(data):
            return 'DOCUMENT MODIFIED'
        return 'INVALID SIGNATURE'
    if fields['digest'] != digest(data):
        return 'DOCUMENT MODIFIED'
    return 'VALID SIGNATURE'


def offline(raw, data, root, expected):
    payload = parse(raw)
    cert = one_certificate(payload['certificate'].encode())
    ca = one_certificate(root)
    if (not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or not ca.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign):
        raise ValueError('Invalid root')
    ca.verify_directly_issued_by(ca)
    cert.verify_directly_issued_by(ca)
    check_profile(cert)
    status = verify_content(payload, data, cert, expected)
    if status != 'VALID SIGNATURE':
        return {'result': status}
    now = datetime.now(timezone.utc)
    valid = all(c.not_valid_before_utc <= now < c.not_valid_after_utc for c in (ca, cert))
    fields = payload.get('manifest', {})
    return {
        'result': 'SIGNATURE VERIFIED OFFLINE' if valid else 'CERTIFICATE OUTSIDE VALIDITY PERIOD',
        'signature_and_digest': 'VALID', 'chain': 'PINNED ROOT MATCH',
        'signer': expected, 'fingerprint': fingerprint(cert), 'version': payload['version'],
        'purpose': fields.get('purpose', 'LEGACY / NO SIGNED PURPOSE'),
        'ca_role_at_issuance': issuer_claim(cert)[0] if fields.get('purpose') in ('TRANSCRIPT', 'RECOMMENDATION') else None,
        'claimed_time_untrusted': fields.get('signed_at'), 'dates_valid_now': valid,
        'revocation': 'UNKNOWN', 'retirement': 'UNKNOWN', 'current_issuer_approval': 'UNKNOWN',
    }


def main():
    parser = argparse.ArgumentParser(description='Verify locally against a separately trusted root. Live status is unknown.')
    parser.add_argument('document', type=Path)
    parser.add_argument('evidence', type=Path)
    parser.add_argument('--ca', type=Path, required=True, help='independently trusted CertiVault root PEM')
    parser.add_argument('--signer', required=True, help='expected username')
    args = parser.parse_args()
    try:
        with args.evidence.open('rb') as handle:
            raw = handle.read(MAX_EVIDENCE + 1)
        report = offline(raw, args.document.read_bytes(), args.ca.read_bytes(), args.signer.strip().lower())
    except (InvalidSignature, OSError, *PARSE_ERRORS):
        report = {'result': 'INVALID EVIDENCE, UNTRUSTED CERTIFICATE OR UNREADABLE FILE'}
    print(json.dumps(report, indent=2))
    return 0 if report['result'] == 'SIGNATURE VERIFIED OFFLINE' else 1


if __name__ == '__main__':
    raise SystemExit(main())
