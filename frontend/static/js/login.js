/* Login-first experience: no setup wizard, no registration. */
async function postJSON(url, data) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
    body: JSON.stringify(data || {})
  });
  const json = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, json };
}

function authenticatedPageUrl(path) {
  const target = path || '/';
  return target === '/' || target.startsWith('/#')
    ? `/index.html${target.slice(1)}`
    : target;
}

async function init() {
  try {
    const res = await fetch('/api/auth/me', { headers: { 'Accept': 'application/json' }, cache: 'no-store' });
    const me = await res.json();
    if (me.authenticated) {
      window.location.href = authenticatedPageUrl(me.must_change_password ? '/change-password.html' : me.redirect);
      return;
    }
  } catch (e) {
    /* Server unreachable: still show the sign-in form so the user gets feedback. */
  }
  const form = document.getElementById('loginForm');
  if (form) form.style.display = 'flex';
}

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
      window.location.href = authenticatedPageUrl(json.must_change_password ? '/change-password.html' : json.redirect);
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
