import io

import pytest

from app import pki
from app.extensions import db
from app.models import Document
from conftest import PASSWORD


def submit_document(client, name, data):
    response = client.post('/documents/upload', data={
        'file': (io.BytesIO(data), name),
    })
    assert response.status_code == 302
    return response.location


def test_upload_chooser_separates_pdf_documents_and_public_certificates(alice, users):
    chooser = alice.get('/upload')
    assert b'Document or course certificate' in chooser.data
    assert b'href="/documents/upload"' in chooser.data
    assert b'href="/certificates/validate"' in chooser.data

    response = alice.post('/certificates/validate', data={
        'certificate': (io.BytesIO(b'%PDF-1.7\n'), 'course-certificate.pdf'),
    })
    assert b'INVALID CERTIFICATE' in response.data
    assert b'Use Upload a document' in response.data
    assert db.session.scalar(db.select(Document)) is None

    public_pem = pki.latest(users[0].id).pem.encode()
    response = alice.post('/certificates/validate', data={
        'certificate': (io.BytesIO(public_pem), 'certivault-certificate.pem'),
    })
    assert b'role="status">\n    VALID' in response.data

    location = submit_document(alice, 'course-certificate.pdf', b'%PDF-1.7\n')
    workspace = alice.get(location)
    assert b'Open file' in workspace.data
    assert f'href="{location}/open"'.encode() in workspace.data


@pytest.mark.parametrize(('name', 'data', 'content_type', 'disposition'), [
    ('certificate.pdf', b'%PDF-1.7\n', 'application/pdf', 'inline'),
    ('image.png', b'\x89PNG\r\n\x1a\n', 'image/png', 'inline'),
    ('image.webp', b'RIFF\x10\x00\x00\x00WEBPVP8X', 'image/webp', 'inline'),
    ('notes.txt', b'<b>Plain text example</b>', 'text/plain', 'inline'),
    ('unknown.docx', b'PK\x03\x04', 'application/octet-stream', 'attachment'),
    ('document.html', b'<b>HTML example</b>', 'application/octet-stream', 'attachment'),
    ('renamed.pdf', b'<b>HTML example</b>', 'application/octet-stream', 'attachment'),
    ('renamed.png', b'<svg xmlns="http://www.w3.org/2000/svg"/>', 'application/octet-stream', 'attachment'),
    ('binary.txt', b'a\x00b', 'application/octet-stream', 'attachment'),
])
def test_open_uses_restricted_preview_types(alice, name, data, content_type, disposition):
    location = submit_document(alice, name, data)
    response = alice.get(location + '/open')
    assert response.data == data
    assert response.mimetype == content_type
    assert response.headers['Content-Disposition'].startswith(disposition)
    assert response.headers['X-Content-Type-Options'] == 'nosniff'
    assert response.headers['Cache-Control'] == 'no-store'
    if disposition == 'inline':
        assert response.headers['Cross-Origin-Resource-Policy'] == 'same-origin'
        assert "default-src 'none'" in response.headers['Content-Security-Policy']
    original = alice.get(location + '/download')
    assert original.data == data
    assert original.headers['Content-Disposition'].startswith('attachment')


def test_only_the_owner_can_open_an_uploaded_file(alice):
    location = submit_document(alice, 'private.txt', b'Private sample')
    alice.post('/logout')
    assert alice.get(location + '/open').status_code == 302
    for other in ('bob', 'carol'):
        assert alice.post('/login', data={'identity': other, 'password': PASSWORD}).status_code == 302
        response = alice.get(location + '/open')
        assert response.status_code == 403
        assert b'Private sample' not in response.data
        alice.post('/logout')
