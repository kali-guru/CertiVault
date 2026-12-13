import secrets
from .forms import ApprovalForm
from .services import check_password, audit
from flask import Blueprint, render_template, abort, flash, redirect, url_for
from flask_login import current_user, login_required
from .extensions import db, limiter
from .models import Document, EncryptedPackage, AuditEvent, User, Certificate, IssuerApproval, now
from . import pki

main = Blueprint('main', __name__)

@main.get('/')
def home():
    return render_template('home.html', title='Secure. Sign. Verify. Protect.')

@main.get('/about')
@main.get('/security')
@main.get('/how-it-works')
def information():
    from flask import request
    return render_template('information.html', title={'/about':'Trust built on evidence','/security':'Security, explained','/how-it-works':'From identity to verified document'}[request.path])

@main.get('/dashboard')
@login_required
def dashboard():
    docs = db.session.scalars(db.select(Document).where(Document.owner_id == current_user.id)).all()
    packages = db.session.scalars(db.select(EncryptedPackage).where(EncryptedPackage.sender_id == current_user.id)).all()
    received = db.session.scalars(db.select(EncryptedPackage).where(EncryptedPackage.recipient_id == current_user.id)).all()
    cert = pki.latest(current_user.id)
    events = db.session.scalars(db.select(AuditEvent).where(AuditEvent.user_id == current_user.id).order_by(AuditEvent.id.desc()).limit(6)).all()
    return render_template('dashboard.html', title='Your security workspace', docs=docs, packages=packages,
                           received=received, role_active=any(pki.allows_purpose(cert, purpose) for purpose in ('TRANSCRIPT', 'RECOMMENDATION')),
                           remaining=pki.days_remaining(cert), signed=sum(bool(d.signatures) for d in docs), cert=cert,
                           status=pki.validate(cert.pem,current_user.id), events=events,
                           parsed=pki.x509.load_pem_x509_certificate(cert.pem.encode()))

@main.get('/audit')
@login_required
def audit_log():
    rows = db.session.scalars(db.select(AuditEvent).where(AuditEvent.user_id == current_user.id).order_by(AuditEvent.id.desc()).limit(500)).all()
    return render_template('audit.html', title='Security activity', events=rows)

@main.get('/admin')
@login_required
def admin():
    if current_user.role != 'ADMIN':
        abort(403)
    return render_template('admin.html', title='Administration', users=db.session.scalars(db.select(User)).all(),
        certificates=db.session.scalars(db.select(Certificate)).all(), validate=pki.validate,
        events=db.session.scalars(db.select(AuditEvent).order_by(AuditEvent.id.desc()).limit(500)).all())

@main.route('/demonstrations', methods=['GET','POST'])
@login_required
@limiter.limit('5 per minute')
def demonstrations():
    from flask import request
    from .demonstrations import run_demonstrations
    results = run_demonstrations() if request.method == 'POST' else None
    return render_template('demonstrations.html', title='Security laboratory', results=results)


@main.route('/admin/users/<int:identifier>/issuer', methods=['GET', 'POST'])
@login_required
@limiter.limit('10 per minute')
def issuer(identifier):
    """The reviewer must confirm the person and appointment outside CertiVault."""
    if current_user.role != 'ADMIN' or identifier == current_user.id:
        abort(403)
    user = db.get_or_404(User, identifier)
    form = ApprovalForm()
    if form.validate_on_submit():
        if not check_password(current_user, form.password.data):
            audit('ISSUER_REVIEW_DENIED', current_user.id, 'FAILURE', f'User {user.id}')
            db.session.commit()
            flash('Password rejected.', 'danger')
        else:
            decision = form.role.data
            grant = db.session.get(IssuerApproval, user.id)
            if decision == 'NONE':
                if grant:
                    db.session.delete(grant)
            else:
                grant = grant or IssuerApproval(user_id=user.id)
                grant.actor_id = current_user.id
                grant.role = decision
                grant.created = now()
                grant.grant_id = secrets.token_hex(16)
                grant.reference = form.reference.data
                db.session.add(grant)
            audit('ISSUER_REVIEW', current_user.id, detail=(
                f'User {user.id} / {decision} / reference {form.reference.data}'))
            db.session.commit()
            flash('Authority withdrawn.' if decision == 'NONE' else
                  'Approved. The account owner must renew to activate this grant.', 'success')
            return redirect(url_for('main.admin'))
    return render_template('form.html', title='Review issuer authority', form=form,
        intro=f'Check {user.name} ({user.username}, {user.email}) and their appointment against '
              'the institutional roster before approval. A new decision replaces any previous grant.')
