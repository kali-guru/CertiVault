import io
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cryptography.hazmat.primitives.serialization import Encoding
from flask_migrate import downgrade, stamp, upgrade

from app import pki, services
from app.crypto import evidence
from app.crypto.primitives import canonical, digest, sign
from app.extensions import db
from app.models import DocumentSignature, EncryptedPackage, IssuerApproval
from app.services import challenge_message, consume_challenge, new_challenge
from conftest import PASSWORD
from test_security import upload


CONTENT = b'Original transcript'
ROOT = Path(__file__).resolve().parents[1]


def login(client, username, logout=True):
    if logout:
        client.post('/logout')
    assert client.post('/login', data={'identity': username, 'password': PASSWORD}).status_code == 302


def rotate(client, cert, password=PASSWORD):
    return client.post(f'/certificates/{cert.id}/renew', data={'password': password})


def packages_for(user_id):
    return db.session.scalars(db.select(EncryptedPackage).where(
        EncryptedPackage.recipient_id == user_id).order_by(EncryptedPackage.id)).all()


def read_package(client, package):
    return client.post(f'/packages/{package.id}/decrypt', data={'password': PASSWORD})


def send_package(sender, doc, recipient):
    assert sender.post(f'/documents/{doc.id}/encrypt', data={'recipient': recipient.id}).status_code == 302


def sign_doc(client, doc, purpose='PERSONAL'):
    return client.post(f'/documents/{doc.id}/sign', data={'password': PASSWORD, 'purpose': purpose})


def verify_doc(client, signed, data=CONTENT, signer='alice'):
    return client.post('/verify', data={'file': (io.BytesIO(data), 'transcript.txt'),
        'evidence': (io.BytesIO(signed), 'evidence.json'), 'signer': signer}).data


def evidence_for(client, record):
    return client.get(f'/signatures/{record.id}/evidence').data


def test_rotation_preserves_old_package_and_retires_login(alice, users):
    _, bob, _ = users
    doc = upload(alice)
    old = pki.latest(bob.id)
    send_package(alice, doc, bob)
    challenge = new_challenge(bob, 'fixture')
    proof = sign(pki.user_key(old, PASSWORD), challenge_message(challenge))
    assert rotate(alice, old).status_code == 403
    login(alice, 'bob')
    assert rotate(alice, old, 'incorrect').status_code == 200
    assert pki.latest(bob.id).id == old.id
    assert rotate(alice, old).status_code == 302
    new = pki.latest(bob.id)
    assert new.fingerprint != old.fingerprint
    assert pki.validate(old.pem) == 'SUPERSEDED'
    assert pki.validate(new.pem) == 'VALID'
    assert rotate(alice, old).status_code == 200
    assert pki.latest(bob.id).id == new.id
    with pytest.raises(ValueError):
        consume_challenge(challenge.id, proof, old.pem.encode(), 'fixture')
    challenge = new_challenge(bob, 'fixture')
    proof = sign(pki.user_key(new, PASSWORD), challenge_message(challenge))
    assert consume_challenge(challenge.id, proof, new.pem.encode(), 'fixture').id == bob.id
    login(alice, 'alice')
    send_package(alice, doc, bob)
    old_package, new_package = packages_for(bob.id)
    assert (old_package.certificate_id, new_package.certificate_id) == (old.id, new.id)
    login(alice, 'bob')
    assert read_package(alice, old_package).data == CONTENT
    assert read_package(alice, new_package).data == CONTENT
    assert alice.post(f'/certificates/{old.id}/revoke',
                      data={'reason': 'KEY_COMPROMISE', 'password': PASSWORD}).status_code == 302
    assert b'Decryption failed' in read_package(alice, old_package).data
    assert read_package(alice, new_package).data == CONTENT


def test_renewal_rolls_back_when_key_storage_fails(alice, users, monkeypatch):
    owner, _, _ = users
    old = pki.latest(owner.id)

    def fail_write(*args):
        raise OSError('Simulated unavailable storage')

    with monkeypatch.context() as fixture:
        fixture.setattr(pki, 'private_write', fail_write)
        assert b'Renewal failed' in rotate(alice, old).data
    assert pki.latest(owner.id).id == old.id
    assert pki.validate(old.pem) == 'VALID'
    assert rotate(alice, old).status_code == 302


def test_expiry_separates_new_use_from_archive(alice, users, monkeypatch):
    _, bob, _ = users
    old = pki.latest(bob.id)
    doc = upload(alice)
    send_package(alice, doc, bob)
    [package] = packages_for(bob.id)
    expiration = pki.x509.load_pem_x509_certificate(old.pem.encode()).not_valid_after_utc

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return (expiration + timedelta(hours=1)).astimezone(tz)

    monkeypatch.setattr(pki, 'datetime', Clock)
    monkeypatch.setattr(services, 'now', lambda: Clock.now(timezone.utc).replace(tzinfo=None))
    assert pki.validate(old.pem) == 'EXPIRED'
    response = alice.post(f'/documents/{doc.id}/encrypt', data={'recipient': bob.id})
    assert b'Recipient certificate is not valid' in response.data
    assert len(packages_for(bob.id)) == 1
    login(alice, 'bob')
    assert read_package(alice, package).data == CONTENT
    assert rotate(alice, old).status_code == 302
    assert pki.validate(pki.latest(bob.id).pem) == 'VALID'
    assert read_package(alice, package).data == CONTENT
    monkeypatch.setitem(pki.current_app.config, 'ARCHIVE_DAYS', 0)
    assert b'Decryption failed' in read_package(alice, package).data


def test_issuer_approval_and_offline_verification(alice, users, tmp_path):
    owner, _, admin = users
    cert = pki.latest(owner.id)
    doc = upload(alice)
    url = f'/admin/users/{owner.id}/issuer'
    grant = {'role': 'REGISTRAR', 'reference': 'Demo-Review-01', 'password': PASSWORD}
    assert alice.post(url, data=grant).status_code == 403
    assert sign_doc(alice, doc, 'TRANSCRIPT').status_code == 200
    assert db.session.scalar(db.select(DocumentSignature)) is None
    login(alice, 'carol')
    assert alice.post(f'/admin/users/{admin.id}/issuer', data=grant).status_code == 403
    assert alice.post(url, data=dict(grant, password='incorrect')).status_code == 200
    assert db.session.get(IssuerApproval, owner.id) is None
    assert alice.post(url, data=grant).status_code == 302
    login(alice, 'alice')
    assert sign_doc(alice, doc, 'TRANSCRIPT').status_code == 200
    assert rotate(alice, cert).status_code == 302
    assert sign_doc(alice, doc, 'RECOMMENDATION').status_code == 200
    assert sign_doc(alice, doc, 'TRANSCRIPT').status_code == 302
    [record] = db.session.scalars(db.select(DocumentSignature)).all()
    exported = evidence_for(alice, record)
    assert b'VALID SIGNATURE' in verify_doc(alice, exported)
    assert b'SIGNER MISMATCH' in verify_doc(alice, exported, signer='bob')
    assert b'DOCUMENT MODIFIED' in verify_doc(alice, exported, b'Edited document')

    pem = pki.ca_certificate().public_bytes(Encoding.PEM)
    data_path, evidence_path, ca_path = (tmp_path / name for name in ('doc.txt', 'proof.json', 'root.pem'))
    data_path.write_bytes(CONTENT)
    evidence_path.write_bytes(exported)
    ca_path.write_bytes(pem)
    result = subprocess.run([sys.executable, str(ROOT / 'app/crypto/evidence.py'), str(data_path),
                             str(evidence_path), '--ca', str(ca_path), '--signer', 'alice'],
                            cwd=tmp_path, check=True, capture_output=True)
    report = json.loads(result.stdout)
    assert report['ca_role_at_issuance'] == 'REGISTRAR'
    assert report['revocation'] == report['current_issuer_approval'] == 'UNKNOWN'

    payload = json.loads(exported)
    payload['manifest']['signed_at'] = '2026-01-01T00:00:00.000000Z'
    assert b'INVALID SIGNATURE' in verify_doc(alice, canonical(payload))
    assert b'INVALID SIGNATURE EVIDENCE' in verify_doc(alice, b'{"version":2,' + exported[1:])
    assert b'INVALID SIGNATURE EVIDENCE' in verify_doc(alice, b' ' * evidence.MAX_EVIDENCE + exported)
    ca_path.write_text('invalid certificate', encoding='utf-8')
    result = subprocess.run([sys.executable, str(ROOT / 'app/crypto/evidence.py'), str(data_path),
                             str(evidence_path), '--ca', str(ca_path), '--signer', 'alice'],
                            cwd=tmp_path, capture_output=True)
    assert result.returncode == 1

    login(alice, 'carol')
    assert alice.post(url, data=dict(grant, role='NONE')).status_code == 302
    assert b'ISSUER APPROVAL NO LONGER CURRENT' in verify_doc(alice, exported)
    assert alice.post(url, data=grant).status_code == 302
    assert b'ISSUER APPROVAL NO LONGER CURRENT' in verify_doc(alice, exported)


def test_v1_records_work_after_migration(alice, users):
    owner, bob, _ = users
    doc = upload(alice)
    cert = pki.latest(owner.id)
    record = DocumentSignature(document_id=doc.id, signer_id=owner.id, certificate_id=cert.id,
                               signature=sign(pki.user_key(cert, PASSWORD), CONTENT), digest=digest(CONTENT))
    db.session.add(record)
    db.session.commit()
    identifier = record.id
    send_package(alice, doc, bob)
    before = evidence_for(alice, record)
    assert json.loads(before)['version'] == 1
    pem = pki.ca_certificate().public_bytes(Encoding.PEM)
    assert evidence.offline(before, CONTENT, pem, 'alice')['result'] == 'SIGNATURE VERIFIED OFFLINE'

    bob_id = bob.id

    # Round-trip an existing v1 dataset through the production migration.
    db.session.remove()
    stamp(revision='head')
    downgrade(revision='9dc4f4a9e5bd')
    upgrade()
    db.session.remove()
    record = db.session.get(DocumentSignature, identifier)
    assert evidence_for(alice, record) == before
    assert b'VALID SIGNATURE' in verify_doc(alice, before)
    assert rotate(alice, record.certificate).status_code == 302
    assert b'Superseded' in verify_doc(alice, before)
    login(alice, 'bob')
    [package] = packages_for(bob_id)
    assert read_package(alice, package).data == CONTENT
