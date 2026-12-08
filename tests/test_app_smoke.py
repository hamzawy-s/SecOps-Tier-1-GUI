import os, json, tempfile, importlib, threading, time
from http.client import HTTPConnection

def start_server():
    os.environ['SOC_PORTAL_DATA_DIR'] = tempfile.mkdtemp()
    os.environ['PORTAL_HOST'] = '127.0.0.1'
    os.environ['PORTAL_PORT'] = '8021'
    # reload modules to pick data dir
    from backend import security
    importlib.reload(security)
    from backend.database import database
    importlib.reload(database)
    from backend import main
    importlib.reload(main)
    t = threading.Thread(target=main.run, daemon=True)
    t.start()
    time.sleep(1)
    return main

def test_health_and_setup_status():
    start_server()
    c = HTTPConnection('127.0.0.1', 8021, timeout=5)
    c.request('GET', '/api/health')
    r = c.getresponse()
    body = json.loads(r.read())
    assert r.status == 200 and body['ok'] is True
    c.close()

    c = HTTPConnection('127.0.0.1', 8021, timeout=5)
    c.request('GET', '/api/auth/me')
    r = c.getresponse()
    body = json.loads(r.read())
    assert body['admin_initialized'] is False
    assert body['configured'] is False
    c.close()
