import io
import json
import secrets
from pathlib import Path
from flask import Blueprint, render_template, redirect, url_for, flash, send_file, abort
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename
from sqlalchemy.exc import SQLAlchemyError
from .extensions import db, limiter
from .models import Certificate, Document, DocumentSignature, EncryptedPackage, User, now
from .forms import UploadForm, PasswordForm, EncryptForm, VerifyForm, SigningForm
from .services import audit, verify_signature, verify_evidence
from .crypto.primitives import digest, sign, encrypt, decrypt, canonical
from .crypto import evidence as proof
from . import pki

documents = Blueprint('documents', __name__)

def owned(identifier):
    doc = db.get_or_404(Document, identifier)
    if doc.owner_id != current_user.id:
        audit('UNAUTHORIZED_ACCESS_ATTEMPT', current_user.id, 'FAILURE', 'Document access denied')
        db.session.commit()
        abort(403)
    return doc

def download(data, name, mime='application/octet-stream'):
    return send_file(io.BytesIO(data), as_attachment=True, download_name=name, mimetype=mime)

@documents.get('/documents')
@login_required
def index():
    docs = db.session.scalars(db.select(Document).where(Document.owner_id == current_user.id).order_by(Document.id.desc())).all()
    return render_template('documents.html', title='My documents', docs=docs)

@documents.get('/upload')
@login_required
def upload_options():
    return render_template('upload_options.html', title='What are you uploading?')


@documents.route('/documents/upload', methods=['GET','POST'])
@login_required
def upload():
    form = UploadForm()
    if form.validate_on_submit():
        data = form.file.data.read()
        name = secure_filename(form.file.data.filename)[:255] or 'document.bin'
        storage = secrets.token_hex(24)
        pki.private_write(pki.vault('uploads', storage), data)
        doc = Document(owner_id=current_user.id, name=name, storage=storage, digest=digest(data), size=len(data))
        db.session.add(doc)
        audit('DOCUMENT_UPLOADED', current_user.id)
        db.session.commit()
        return redirect(url_for('documents.detail', identifier=doc.id))
    return render_template('form.html', title='Upload a document', form=form, upload_choice='document',
                           intro='Upload a PDF, photo, coursework file or course certificate. Your original stays in private storage without encryption at rest.')

@documents.get('/documents/<int:identifier>')
@login_required
def detail(identifier):
    return render_template('document.html', title='Document workspace', doc=owned(identifier))

PREVIEW_SIGNATURES = {
    '.pdf': ('application/pdf', (b'%PDF-',)),
    '.png': ('image/png', (b'\x89PNG\r\n\x1a\n',)),
    '.jpg': ('image/jpeg', (b'\xff\xd8\xff',)),
    '.jpeg': ('image/jpeg', (b'\xff\xd8\xff',)),
    '.gif': ('image/gif', (b'GIF87a', b'GIF89a')),
}


def preview_type(name, data):
    """Only return media types we explicitly support. Never trust the upload MIME header."""
    extension = Path(name).suffix.lower()
    match = PREVIEW_SIGNATURES.get(extension)
    if match and data.startswith(match[1]):
        return match[0]
    if extension == '.webp' and data.startswith(b'RIFF') and data[8:16] in (
            b'WEBPVP8 ', b'WEBPVP8L', b'WEBPVP8X'):
        return 'image/webp'
    if extension in {'.txt', '.md', '.csv'} and b'\x00' not in data:
        try:
            data.decode('utf-8')
        except UnicodeDecodeError:
            return None
        return 'text/plain'
    return None


@documents.get('/documents/<int:identifier>/open')
@login_required
def open_file(identifier):
    doc = owned(identifier)
    data = pki.vault('uploads', doc.storage).read_bytes()
    media_type = preview_type(doc.name, data)
    if media_type is None:
        return download(data, doc.name)
    response = send_file(io.BytesIO(data), download_name=doc.name, mimetype=media_type)
    response.headers['Content-Security-Policy'] = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    response.headers['Cross-Origin-Resource-Policy'] = 'same-origin'
    return response


@documents.get('/documents/<int:identifier>/download')
@login_required
def original(identifier):
    doc = owned(identifier)
    return download(pki.vault('uploads', doc.storage).read_bytes(), doc.name)

@documents.route('/documents/<int:identifier>/sign', methods=['GET','POST'])
@login_required
@limiter.limit('10 per minute')
def signing(identifier):
    doc = owned(identifier)
    form = SigningForm()
    cert = pki.latest(current_user.id)
    form.purpose.choices = [('PERSONAL', 'Personal signature')]
    for purpose in ('TRANSCRIPT', 'RECOMMENDATION'):
        if pki.allows_purpose(cert, purpose):
            form.purpose.choices.append((purpose, 'Official ' + purpose.lower()))
    if form.validate_on_submit():
        try:
            key = pki.user_key(cert, form.password.data)
            parsed = pki.reserve_current(cert, current_user.id)
            if not pki.allows_purpose(cert, form.purpose.data):
                raise ValueError('Issuer approval changed')
            data = pki.vault('uploads', doc.storage).read_bytes()
            created = now()
            manifest = proof.manifest_for(data, parsed, form.purpose.data, created)
            if manifest['digest'] != doc.digest:
                raise ValueError('Stored document changed')
            signature = sign(key, proof.signed_bytes(manifest))
            db.session.add(DocumentSignature(
                document_id=doc.id, signer_id=current_user.id, certificate_id=cert.id,
                signature=signature, digest=doc.digest, created=created,
                manifest=canonical(manifest).decode('ascii')))
            audit('DOCUMENT_SIGNED', current_user.id)
            db.session.commit()
            flash('Document signed using RSA-PSS / SHA-256.', 'success')
            return redirect(url_for('documents.detail', identifier=doc.id))
        except (ValueError, OSError, SQLAlchemyError):
            db.session.rollback()
            flash('Signing failed. Check file integrity, key passphrase and certificate status.', 'danger')
    return render_template('form.html', title='Sign '+doc.name, form=form, intro='Signing proves integrity and private-key possession. It does not encrypt the document.')

@documents.get('/signatures/<int:identifier>/evidence')
@login_required
def evidence(identifier):
    record = db.get_or_404(DocumentSignature, identifier)
    owned(record.document_id)
    data = proof.envelope(record)
    return download(canonical(data), 'signature-evidence.json', 'application/json')

@documents.post('/signatures/<int:identifier>/verify')
@login_required
def verify_stored(identifier):
    record = db.get_or_404(DocumentSignature, identifier)
    doc = owned(record.document_id)
    result = verify_signature(record, pki.vault('uploads', doc.storage).read_bytes(), current_user.id)
    audit('SIGNATURE_VERIFIED' if result == 'VALID SIGNATURE' else 'SIGNATURE_INVALID', current_user.id, 'SUCCESS' if result == 'VALID SIGNATURE' else 'FAILURE', result)
    db.session.commit()
    flash(result, 'success' if result == 'VALID SIGNATURE' else 'danger')
    return redirect(url_for('documents.detail', identifier=doc.id))

@documents.route('/verify', methods=['GET','POST'])
@login_required
def verify_external():
    form = VerifyForm()
    result = info = None
    if form.validate_on_submit():
        try:
            payload = proof.parse(form.evidence.data.read(proof.MAX_EVIDENCE + 1))
            parsed = proof.one_certificate(payload['certificate'].encode())
            status = pki.validate_for_verification(payload['certificate'])
            if status != 'VALID':
                result = 'CERTIFICATE ' + status
            else:
                record = db.session.scalar(db.select(Certificate).where(
                    Certificate.fingerprint == proof.fingerprint(parsed)))
                result = verify_evidence(payload, form.file.data.read(), record, parsed,
                                         form.signer.data.strip().lower())
                if result == 'VALID SIGNATURE':
                    manifest = payload.get('manifest', {})
                    purpose = manifest.get('purpose', 'Legacy signature')
                    info = {'Signer': record.user.username, 'Certificate serial': record.serial,
                            'Fingerprint': record.fingerprint, 'Purpose': purpose,
                            'Certificate lifecycle': 'Superseded' if record.retired_at else 'Current',
                            'Issuer authority': proof.ROLES.get(purpose) or 'Account only',
                            'Claimed signing time (not trusted timestamp)':
                                manifest.get('signed_at', 'Unsigned legacy field omitted')}
        except proof.PARSE_ERRORS:
            result = 'INVALID SIGNATURE EVIDENCE'
        audit('SIGNATURE_VERIFIED' if result == 'VALID SIGNATURE' else 'SIGNATURE_INVALID', current_user.id, 'SUCCESS' if result == 'VALID SIGNATURE' else 'FAILURE', result)
        db.session.commit()
    return render_template('form.html', title='Verify a signed document', form=form, result=result, info=info, intro='Upload the exact document and detached evidence shared by its signer. Verification uses current certificate validity and revocation status.')

@documents.route('/documents/<int:identifier>/encrypt', methods=['GET','POST'])
@login_required
def encryption(identifier):
    doc = owned(identifier)
    form = EncryptForm()
    users = db.session.scalars(db.select(User).order_by(User.username)).all()
    form.recipient.choices = [(u.id, u.username+' · '+u.name) for u in users]
    if form.validate_on_submit():
        cert = pki.latest(form.recipient.data)
        destination = None
        try:
            public = pki.reserve_current(cert, form.recipient.data).public_key()
            record = EncryptedPackage(sender_id=current_user.id, recipient_id=form.recipient.data, certificate_id=cert.id, name=doc.name, storage=secrets.token_hex(24))
            db.session.add(record)
            db.session.flush()
            package = encrypt(public, pki.vault('uploads', doc.storage).read_bytes(), package_metadata(record))
            path = pki.vault('encrypted', record.storage)
            pki.private_write(path, canonical(package))
            destination = path
            audit('DOCUMENT_ENCRYPTED', current_user.id)
            db.session.commit()
            flash('Encrypted package delivered to recipient.', 'success')
            return redirect(url_for('documents.packages'))
        except ValueError:
            db.session.rollback()
            flash('Recipient certificate is not valid.', 'danger')
        except (OSError, SQLAlchemyError):
            db.session.rollback()
            if destination:
                destination.unlink(missing_ok=True)
            flash('Package could not be stored.', 'danger')
    return render_template('form.html', title='Encrypt '+doc.name, form=form, intro='A fresh AES-256 key encrypts this document. RSA-OAEP wraps that key for your chosen recipient.')

def package_metadata(record):
    return dict(sender=record.sender_id, recipient=record.recipient_id, fingerprint=record.certificate.fingerprint,
                created=record.created.isoformat(), name=record.name, package_id=record.id)

@documents.get('/packages')
@login_required
def packages():
    rows = db.session.scalars(db.select(EncryptedPackage).where((EncryptedPackage.sender_id == current_user.id)|(EncryptedPackage.recipient_id == current_user.id)).order_by(EncryptedPackage.id.desc())).all()
    return render_template('packages.html', title='Encrypted exchange', packages=rows)

@documents.get('/packages/<int:identifier>/download')
@login_required
def package_download(identifier):
    row = db.get_or_404(EncryptedPackage, identifier)
    if current_user.id not in (row.sender_id, row.recipient_id):
        abort(403)
    return download(pki.vault('encrypted', row.storage).read_bytes(), 'encrypted-package.json','application/json')

@documents.route('/packages/<int:identifier>/decrypt', methods=['GET','POST'])
@login_required
@limiter.limit('10 per minute')
def decryption(identifier):
    row = db.get_or_404(EncryptedPackage, identifier)
    if row.recipient_id != current_user.id:
        audit('UNAUTHORIZED_ACCESS_ATTEMPT', current_user.id, 'FAILURE','Recipient mismatch')
        db.session.commit()
        abort(403)
    form = PasswordForm()
    if form.validate_on_submit():
        try:
            pki.require_package_key(row, current_user.id)
            package = json.loads(pki.vault('encrypted', row.storage).read_bytes())
            data = decrypt(pki.user_key(row.certificate, form.password.data), package, package_metadata(row))
            audit('DOCUMENT_DECRYPTED', current_user.id)
            db.session.commit()
            return download(data, row.name)
        except Exception:
            db.session.rollback()
            audit('DECRYPTION_FAILED', current_user.id, 'FAILURE')
            db.session.commit()
            flash('Decryption failed. Check passphrase, certificate status and package integrity.', 'danger')
    return render_template('form.html', title='Decrypt '+row.name, form=form, intro='Only the intended recipient may decrypt. Plaintext is returned as a download and is never written to a temporary file.')
