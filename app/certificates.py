from flask import Blueprint, render_template, redirect, url_for, flash, abort
from flask_login import login_required, current_user
from cryptography import x509
from .extensions import db, limiter
from sqlalchemy.exc import SQLAlchemyError
from .models import Certificate, CertificateRevocation
from .forms import ValidateForm, RevokeForm, RenewForm
from .services import audit, check_password, renew
from .documents import download
from . import pki

certificates = Blueprint('certificates', __name__)

@certificates.get('/certificates')
@login_required
def index():
    rows = db.session.scalars(db.select(Certificate).where(Certificate.user_id == current_user.id).order_by(Certificate.id.desc())).all()
    return render_template('certificates.html', title='My cryptographic identity', certificates=rows, days_remaining=pki.days_remaining, validate=pki.validate, parse=lambda c:x509.load_pem_x509_certificate(c.pem.encode()))

@certificates.get('/certificates/<int:identifier>/download')
@login_required
def public_download(identifier):
    cert = db.get_or_404(Certificate, identifier)
    if cert.user_id != current_user.id and current_user.role != 'ADMIN':
        abort(403)
    return download(cert.pem.encode(), 'certivault-certificate.pem','application/x-pem-file')

@certificates.get('/ca.pem')
def root_download():
    from cryptography.hazmat.primitives.serialization import Encoding
    return download(pki.ca_certificate().public_bytes(Encoding.PEM), 'certivault-root-ca.pem','application/x-pem-file')

@certificates.route('/certificates/validate', methods=['GET','POST'])
@login_required
def validation():
    form = ValidateForm()
    result = None
    result_detail = None
    if form.validate_on_submit():
        upload = form.certificate.data
        data = upload.read(32769)
        from_pdf = (upload.filename or '').lower().endswith('.pdf') or data.startswith(b'%PDF-')
        if from_pdf:
            result = 'INVALID CERTIFICATE'
            result_detail = 'This is a PDF document. Use Upload a document to store, open or sign it.'
        elif len(data) > 32768:
            result = 'INVALID CERTIFICATE'
            result_detail = 'The public certificate exceeds the 32 KiB PEM upload limit.'
        else:
            result = pki.validate(data)
            if result == 'INVALID CERTIFICATE':
                result_detail = 'Choose the public PEM certificate downloaded from My certificates.'
        accepted = result == 'VALID'
        audit('CERTIFICATE_VALIDATED' if accepted else 'CERTIFICATE_VALIDATION_FAILED',
              current_user.id, 'SUCCESS' if accepted else 'FAILURE', result)
        db.session.commit()
    return render_template('form.html', title='Check a public certificate', form=form,
                           result=result, result_detail=result_detail, upload_choice='certificate',
                           intro='Select a public-key certificate in PEM format to check its issuer, '
                                 'account, dates and revocation. CertiVault checks trust for this instance.')


@certificates.route('/certificates/<int:identifier>/revoke', methods=['GET','POST'])
@login_required
def revoke(identifier):
    cert = db.get_or_404(Certificate, identifier)
    if cert.user_id != current_user.id and current_user.role != 'ADMIN':
        abort(403)
    form = RevokeForm()
    if form.validate_on_submit():
        if not check_password(current_user, form.password.data):
            flash('Password rejected.', 'danger')
        elif cert.revocation:
            flash('Certificate already revoked.', 'warning')
        else:
            db.session.add(CertificateRevocation(certificate_id=cert.id, actor_id=current_user.id, reason=form.reason.data))
            audit('CERTIFICATE_REVOKED', current_user.id, detail='Serial '+cert.serial)
            db.session.commit()
            flash('Certificate permanently revoked. Existing encrypted packages using this certificate can no longer be decrypted through this application.', 'warning')
            return redirect(url_for('certificates.index'))
    return render_template('form.html', title='Revoke certificate', form=form, intro='This is irreversible. It blocks certificate authentication, signing, verification and decryption for this certificate. Password login remains available.')


@certificates.route('/certificates/<int:identifier>/renew', methods=['GET', 'POST'])
@login_required
@limiter.limit('5 per minute')
def renew_certificate(identifier):
    cert = db.get_or_404(Certificate, identifier)
    if cert.user_id != current_user.id:
        abort(403)
    form = RenewForm()
    if form.validate_on_submit():
        try:
            renew(current_user, cert, form.password.data)
        except (ValueError, OSError, SQLAlchemyError):
            db.session.rollback()
            flash('Renewal failed. Check your password and certificate status.', 'danger')
        else:
            flash('New certificate issued. Export the new key for certificate login.', 'success')
            return redirect(url_for('certificates.index'))
    return render_template('form.html', title='Renew certificate', form=form, intro=(
        'A new RSA key replaces the current one immediately. Existing signatures can still pass '
        'while the old certificate remains within its validity period and unrevoked. Older packages remain readable '
        'during the archive window unless revoked.'))
