# Certificate renewal and document verification

## Upgrade an existing instance

Stop writes and back up the database, the matching CA files, the encrypted key vault, uploads, packages and environment configuration as one set. With the updated code and the existing instance selected, run:

```bash
flask --app run db upgrade
flask --app run db check
```

The container runs the upgrade during startup. The migration adds retirement dates, signed manifests and issuer approvals. Existing certificate IDs, private key paths, signatures and encrypted packages stay in place. If rolling back after the new features were used, restore the matching pre-upgrade backup. The older app cannot enforce the new lifecycle state or read signed manifests.

## Rotate a key

1. Sign in with your account password and open **My certificates**.
2. Choose **Renew and rotate key** and confirm the account password. CertiVault creates a fresh RSA-3072 key and certificate and records the previous certificate as retired. A certificate can be renewed after ordinary expiry.
3. Export the current encrypted key and public certificate again if you use certificate login. Pending challenges tied to the previous key will fail.

The dashboard shows an expiry notice starting 30 days before expiry and a more prominent notice in the final seven days. These reminders appear in the app.

| Certificate state | Login proof, new signing, or new encryption | Current online signature verification | Existing package decryption |
| --- | --- | --- | --- |
| Active | Allowed | Allowed | Allowed |
| Replaced through renewal | Blocked | Allowed until certificate expiry if otherwise valid | Allowed within the archive window |
| Expired | Blocked | Blocked | Allowed within the archive window |
| Explicitly revoked | Blocked | Blocked | Blocked |

The archive window defaults to 365 days after the earlier of expiry or retirement. Set `ARCHIVE_DAYS` in the environment, with `0` closing access at expiry or retirement. The package must have been created while the original certificate was eligible. The original private key and passphrase are required. This policy limits application access and does not erase old keys or downloaded packages. Self-service renewal excludes explicitly revoked certificates. Recovery after compromise is outside the prototype.

## Verify and approve an issuer

1. A second person with the administrator role checks the account's identity and institutional appointment against an institutional roster or independently confirmed appointment record.
2. In **Administration**, choose **Review** next to the account. Choose **Registrar** for transcripts or **Lecturer** for recommendations. Record an internal review reference and confirm the administrator password. Use a ticket identifier with no personal information.
3. The issuer chooses **Renew and rotate key** to activate the grant. The new certificate binds the role and a unique approval identifier to the account. In **Sign document**, choose the official purpose. Any certificate owner may still create a personal signature.
4. To withdraw authority, repeat the review and choose **Withdraw issuer authority**. Existing official signatures fail the online current-approval check. A subsequent approval has a new identifier and does not reactivate the old grant.

CertiVault records the reviewer, decision, date and reference. The reviewer is responsible for the roster check. The institution's trust depends on who runs the CA and how that check is performed.

## Verify outside CertiVault

Obtain the document and evidence JSON from the sender. Obtain the public CertiVault root CA through an independently authenticated channel and confirm its SHA-256 fingerprint. Use `app/crypto/evidence.py` and `app/crypto/primitives.py` together with the installed `cryptography` dependency. The verifier requires neither Flask nor its database.

```bash
python app/crypto/evidence.py transcript.txt signature-evidence.json \
  --ca certivault-root-ca.pem --signer registrar
```

The tool checks version 2 evidence schema, document digest, signed purpose, expected username, certificate fingerprint, issuer signature and certificate dates. It also supports existing version 1 evidence, which contains a signature over the original document bytes and carries no verified official purpose. The verifier exits with status 0 for a matching signature within current certificate dates. Revocation, certificate retirement and current issuer approval remain **UNKNOWN** offline. For a current decision, check the application. The signed time is the app's claimed time. Trusted historical validation requires independent timestamping and certificate-status evidence.

RSA-OAEP files use retained recipient keys. Key rotation keeps files readable under the policy above, and recorded packages can still be exposed by later compromise of their original decryption keys. HTTPS with properly authenticated ephemeral TLS protects browser traffic as a separate layer.
