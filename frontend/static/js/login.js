async function postJSON(url, data) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
    body: JSON.stringify(data || {})
  });
  const json = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, json };
}

function redirectForRole(role) {
  if (role === 'TIER2_ANALYST') return '/#tier2-overview';
  return '/';
}

async function init() {
  try {
    const res = await fetch('/api/auth/me', { headers: { 'Accept': 'application/json' }});
    const me = await res.json();
    if (me.authenticated) { window.location.href = redirectForRole(me.role); return; }
    if (!me.admin_initialized) {
      document.getElementById('setupAdminBox').style.display = 'block';
      document.getElementById('loginSubtitle').textContent = 'Create the local administrator account to begin setup.';
    } else {
      document.getElementById('loginForm').style.display = 'flex';
    }
  } catch (e) {
    document.getElementById('loginForm').style.display = 'flex';
  }
}

const setupForm = document.getElementById('setupForm');
if (setupForm) setupForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = document.getElementById('setupError');
  const btn = document.getElementById('setupBtn');
  err.style.display = 'none';
  btn.disabled = true; btn.textContent = 'Creating account...';
  try {
    const { ok, json } = await postJSON('/api/setup/admin', {
      username: document.getElementById('setup_username').value.trim(),
      password: document.getElementById('setup_password').value,
      confirm_password: document.getElementById('setup_password2').value,
    });
    if (ok && json.ok) { window.location.href = '/'; return; }
    err.textContent = json.error || 'Setup failed.'; err.style.display = 'block';
  } catch (e) {
    err.textContent = 'Could not reach the local portal server.'; err.style.display = 'block';
  } finally { btn.disabled = false; btn.textContent = 'Create Administrator & Continue'; }
});

document.getElementById('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = document.getElementById('loginError');
  const btn = document.getElementById('loginBtn');
  err.style.display = 'none';
  btn.disabled = true;
  btn.textContent = 'Signing in...';
  try {
    const { ok, json } = await postJSON('/api/auth/login', {
      username: document.getElementById('username').value.trim(),
      password: document.getElementById('password').value
    });
    if (ok && json.ok) {
      window.location.href = '/';
      return;
    }
    err.textContent = json.error || 'Sign-in failed.';
    err.style.display = 'block';
  } catch (e) {
    err.textContent = 'Could not reach the portal server.';
    err.style.display = 'block';
  } finally {
    btn.disabled = false;
    btn.textContent = 'Sign In';
  }
});

init();
