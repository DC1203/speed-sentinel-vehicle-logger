    const userForm = document.getElementById('userForm');
    const adminForm = document.getElementById('adminForm');
    const userPass = document.getElementById('userPass');
    const adminPass = document.getElementById('adminPass');
    let loginKeyPromise;

    function pemToArrayBuffer(pem) {
      const base64 = pem.replace(/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s+/g, '');
      const binary = atob(base64);
      return Uint8Array.from(binary, (ch) => ch.charCodeAt(0)).buffer;
    }

    function bytesToBase64(bytes) {
      let binary = '';
      bytes.forEach((b) => { binary += String.fromCharCode(b); });
      return btoa(binary);
    }

    async function getLoginPublicKey() {
      if (!loginKeyPromise) {
        loginKeyPromise = fetch('/api/security/public-key')
          .then((res) => {
            if (!res.ok) throw new Error('Unable to load login security config');
            return res.json();
          })
          .then((data) => crypto.subtle.importKey(
            'spki',
            pemToArrayBuffer(data.publicKey),
            { name: 'RSA-OAEP', hash: 'SHA-256' },
            false,
            ['encrypt']
          ));
      }
      return loginKeyPromise;
    }

    async function encryptLoginField(value) {
      const key = await getLoginPublicKey();
      const encrypted = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'RSA-OAEP' },
        key,
        new TextEncoder().encode(String(value))
      ));
      return {
        alg: 'rsa-oaep-sha256',
        data: bytesToBase64(encrypted)
      };
    }

    async function loginViaApi(username, password, role) {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: await encryptLoginField(username),
          password: await encryptLoginField(password),
          role: await encryptLoginField(role)
        })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || 'Login failed');
      }
      return data;
    }

    document.getElementById('showUserPass').addEventListener('change', (e) => {
      userPass.type = e.target.checked ? 'text' : 'password';
    });

    document.getElementById('showAdminPass').addEventListener('change', (e) => {
      adminPass.type = e.target.checked ? 'text' : 'password';
    });

    userForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const username = document.getElementById('userName').value.trim();
      const password = userPass.value.trim();
      const msg = document.getElementById('userMsg');

      if (!username || !password) {
        msg.textContent = 'Please enter username and password.';
        msg.className = 'msg error';
        return;
      }

      try {
        const data = await loginViaApi(username, password, 'user');
        msg.textContent = `User login successful for ${data.username}. Redirecting...`;
        msg.className = 'msg ok';
        sessionStorage.setItem('cmrg_user', data.username);
        sessionStorage.setItem('cmrg_role', data.role);
        sessionStorage.removeItem('cmrg_admin');
        sessionStorage.setItem('cmrg_token', data.token);
        sessionStorage.setItem('cmrg_csrf', data.csrfToken);
        sessionStorage.setItem('cmrg_data_key', data.dataKey);
        setTimeout(() => {
          window.location.href = 'user-dashboard.html';
        }, 600);
      } catch (err) {
        msg.textContent = err.message || 'Invalid user ID or password.';
        msg.className = 'msg error';
      }
    });

    adminForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const adminId = document.getElementById('adminName').value.trim();
      const password = adminPass.value.trim();
      const msg = document.getElementById('adminMsg');

      if (!adminId || !password) {
        msg.textContent = 'Please enter admin id and password.';
        msg.className = 'msg error';
        return;
      }

      try {
        const data = await loginViaApi(adminId, password, 'admin');
        msg.textContent = `Admin login successful for ${data.username}. Redirecting...`;
        msg.className = 'msg ok';
        sessionStorage.setItem('cmrg_admin', data.username);
        sessionStorage.setItem('cmrg_role', data.role);
        sessionStorage.removeItem('cmrg_user');
        sessionStorage.setItem('cmrg_token', data.token);
        sessionStorage.setItem('cmrg_csrf', data.csrfToken);
        sessionStorage.setItem('cmrg_data_key', data.dataKey);
        setTimeout(() => {
          window.location.href = 'admin-dashboard.html';
        }, 600);
      } catch (err) {
        msg.textContent = err.message || 'Invalid admin ID or password.';
        msg.className = 'msg error';
      }
    });
