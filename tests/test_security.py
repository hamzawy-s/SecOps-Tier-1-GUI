import os, importlib, tempfile
from pathlib import Path

def test_password_hash_and_verify():
    os.environ['SOC_PORTAL_DATA_DIR'] = tempfile.mkdtemp()
    from backend import security
    importlib.reload(security)
    h = security.hash_password('StrongPass123!')
    assert h.startswith('pbkdf2$')
    assert security.verify_password('StrongPass123!', h)
    assert not security.verify_password('wrong', h)

def test_config_masks_secrets():
    os.environ['SOC_PORTAL_DATA_DIR'] = tempfile.mkdtemp()
    from backend import security
    importlib.reload(security)
    cfg = security.load_config()
    cfg['shuffle_api_key'] = 'secret-key-123456'
    cfg['splunk_password'] = 'secret-pass-123456'
    saved = security.save_config(cfg)
    # saved returns unprotected merged config; public must mask
    pub = security.public_config(saved)
    assert pub['shuffle_api_key'] == {'set': True}
    assert pub['splunk_password'] == {'set': True}
    # on disk should not contain plaintext
    raw = Path(os.environ['SOC_PORTAL_DATA_DIR']) / 'config.json'
    text = raw.read_text()
    assert 'secret-key-123456' not in text
    assert 'secret-pass-123456' not in text

def test_fresh_config_has_no_defaults():
    os.environ['SOC_PORTAL_DATA_DIR'] = tempfile.mkdtemp()
    for k in ['SPLUNK_SERVER_ADDRESS','SPLUNK_HEC_URL','SPLUNK_HEC_TOKEN','SHUFFLE_BASE_URL','SHUFFLE_API_KEY']:
        os.environ.pop(k, None)
    from backend import security
    importlib.reload(security)
    cfg = security.load_config()
    assert cfg['admin_initialized'] is False
    assert cfg['configured'] is False
    assert cfg['splunk_server'] == ''
    assert cfg['shuffle_base_url'] == ''
    assert cfg['portal_admin_password_hash'] == ''

def test_windows_default_data_dir_matches_application_location():
    if os.name != 'nt':
        return
    data_dir_override = os.environ.pop('SOC_PORTAL_DATA_DIR', None)
    from backend import security
    try:
        importlib.reload(security)
        assert security.DATA_DIR == (Path.home() / '.soc_portal_gui').resolve()
    finally:
        if data_dir_override is not None:
            os.environ['SOC_PORTAL_DATA_DIR'] = data_dir_override
        importlib.reload(security)
