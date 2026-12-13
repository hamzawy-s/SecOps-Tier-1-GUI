/* Separate password-change screen (never mixes with account creation). */
async function postJSON(url, data) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
    body: JSON.stringify(data || {})
  });
  const json = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, json };
}

async function init() {
  try {
    const res = await fetch('/api/auth/me', { headers: { 'Accept': 'application/json' }, cache: 'no-store' });
    const me = await res.json();
    if (!me.authenticated) { window.location.href = '/'; return; }
    const name = me.display_name || me.user || 'your account';
    const el = document.getElementById('changeUser');
    if (el) el.textContent = name;
    if (me.must_change_password) {
      const note = document.getElementById('mustChangeNote');
      if (note) note.style.display = 'block';
      const back = document.getElementById('backLink');
      if (back) back.style.display = 'none';
    }
  } catch (e) {
    window.location.href = '/';
  }
}

document.getElementById('changeForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = document.getElementById('changeError');
  const btn = document.getElementById('changeBtn');
  err.style.display = 'none';
  btn.disabled = true;
  btn.textContent = 'Updating...';
  try {
    const { ok, json } = await postJSON('/api/auth/change-password', {
      current_password: document.getElementById('current_password').value,
      new_password: document.getElementById('new_password').value,
      confirm_password: document.getElementById('confirm_password').value,
    });
    if (ok && json.ok) {
      window.location.href = json.redirect || '/';
      return;
    }
    err.textContent = json.error || 'Password change failed.';
    err.style.display = 'block';
  } catch (e) {
    err.textContent = 'Could not reach the portal server.';
    err.style.display = 'block';
  } finally {
    btn.disabled = false;
    btn.textContent = 'Update Password';
  }
});

document.getElementById('logoutBtn').addEventListener('click', async () => {
  await postJSON('/api/auth/logout', {});
  window.location.href = '/';
});

init();
