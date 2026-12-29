import os

import pytest

from eventshield.pii_vault import AES256PIIVault


def test_vault_rejects_wrong_key_size():
    with pytest.raises(ValueError):
        AES256PIIVault(b"short-key")


def test_masks_email_phone_ssn_account_and_roundtrips():
    vault = AES256PIIVault(os.urandom(32))
    raw = "Email alice@example.com, call 415-555-0199, SSN 123-45-6789, acct ACCT-48291044."
    masked, token_ids = vault.tokenize_text(raw)

    assert "alice@example.com" not in masked
    assert "415-555-0199" not in masked
    assert "123-45-6789" not in masked
    assert "ACCT-48291044" not in masked
    assert "[PII_EMAIL_1]" in masked
    assert "[PII_PHONE_1]" in masked
    assert "[PII_SSN_1]" in masked
    assert "[PII_ACCOUNT_ID_1]" in masked
    assert len(token_ids) == 4

    recovered = [vault.detokenize(tid) for tid in token_ids]
    assert set(recovered) == {"alice@example.com", "415-555-0199", "123-45-6789", "ACCT-48291044"}


def test_fresh_nonce_for_repeated_values():
    vault = AES256PIIVault(os.urandom(32))
    _, ids = vault.tokenize_text("a@b.com and a@b.com")
    assert len(ids) == 2
    assert ids[0] != ids[1]
    assert vault._records[ids[0]].nonce != vault._records[ids[1]].nonce
