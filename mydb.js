// MyDB client SDK: works in browsers and Node 18+.
// const db = new MyDB('https://your-server.com', 'mydb_yourkey');
// await db.collection('users').add({ name: 'Ann' });
class MyDB {
  constructor(url, apiKey) {
    this.url = url.replace(/\/$/, ''); this.key = apiKey;
    this.token = (typeof localStorage !== 'undefined' && localStorage.getItem('mydb_token_' + apiKey)) || null;
    const self = this;
    if (typeof location !== 'undefined' && /mydb_(token|error)=/.test(location.hash)) { // returning from GitHub login
      const q = new URLSearchParams(location.hash.slice(1));
      if (q.get('mydb_token')) { this.token = q.get('mydb_token'); try { localStorage.setItem('mydb_token_' + apiKey, this.token); } catch {} }
      if (q.get('mydb_error')) this.authError = q.get('mydb_error');
      history.replaceState(null, '', location.pathname + location.search);
    }
    // Auth: await db.auth.signUp(email, pw) / signIn(email, pw) / me() / signOut()
    this.auth = {
      async _done(r) { self.token = r.token; try { localStorage.setItem('mydb_token_' + self.key, r.token); } catch {} return r.user; },
      async signUp(email, password) { return this._done(await self._req('POST', '/v1/auth/signup', { email, password })); },
      async signIn(email, password) { return this._done(await self._req('POST', '/v1/auth/login', { email, password })); },
      config: () => self._req('GET', '/v1/auth/config'),
      // Google: db.auth.googleButton(element, user => ...) draws the official button
      async signInWithGoogle(idToken) { return this._done(await self._req('POST', '/v1/auth/google', { id_token: idToken })); },
      async googleButton(el, onUser, onError) {
        const cfg = await this.config(); if (!cfg.google) throw new Error('Google login is not enabled');
        if (!window.google?.accounts) await new Promise((ok, no) => { const s = document.createElement('script'); s.src = 'https://accounts.google.com/gsi/client'; s.onload = ok; s.onerror = no; document.head.appendChild(s); });
        google.accounts.id.initialize({ client_id: cfg.google.client_id, callback: (r) => this.signInWithGoogle(r.credential).then(onUser, onError || console.error) });
        google.accounts.id.renderButton(el, { theme: 'outline', size: 'large' });
      },
      // GitHub: redirects away and comes back signed in (the token is picked up automatically on page load)
      signInWithGitHub(returnTo) { location.href = `${self.url}/v1/auth/github/start?key=${encodeURIComponent(self.key)}&redirect=${encodeURIComponent(returnTo || location.href.split('#')[0])}`; },
      // Phone: await db.auth.sendCode('+15551234567'); then await db.auth.verifyCode('+15551234567', '123456')
      sendCode: (phone) => self._req('POST', '/v1/auth/phone/send', { phone }),
      async verifyCode(phone, code) { return this._done(await self._req('POST', '/v1/auth/phone/verify', { phone, code })); },
      me() { return self.token ? self._req('GET', '/v1/auth/me').catch(() => null) : Promise.resolve(null); },
      signOut() { self.token = null; try { localStorage.removeItem('mydb_token_' + self.key); } catch {} },
    };
    // Files: await db.files.upload(fileOrBlob, 'name.png') -> {id,url,...}; db.files.url(id) works in <img src>
    this.files = {
      async upload(file, name) {
        name = name || file.name || 'file';
        const r = await fetch(`${self.url}/v1/files?name=${encodeURIComponent(name)}`, { method: 'POST',
          headers: { 'Content-Type': file.type || 'application/octet-stream', 'x-api-key': self.key }, body: file });
        const j = await r.json(); if (!r.ok) throw new Error(j.error); return j;
      },
      list: () => self._req('GET', '/v1/files'),
      delete: (id) => self._req('DELETE', `/v1/files/${id}`),
      url: (id) => `${self.url}/v1/files/${id}?key=${encodeURIComponent(self.key)}` + (self.token ? `&token=${self.token}` : ''),
    };
    // Payments (Paystack / Stripe, set up per project in the console):
    // const { url } = await db.payments.checkout({ provider: 'paystack', items: [{ id: productId, qty: 2 }], callback_url: location.href }); location.href = url;
    // The server prices the order from your "products" documents (field: price), saves it in "orders" and marks it paid when the provider confirms.
    this.payments = {
      checkout: (opts) => self._req('POST', '/v1/payments/initialize', opts),
      get: (ref) => self._req('GET', `/v1/payments/${ref}`),
      verify: (ref) => self._req('POST', `/v1/payments/${ref}/verify`), // ask the provider now (use after the customer returns)
      list: () => self._req('GET', '/v1/payments'),
    };
  }
  async _req(method, path, body) {
    const r = await fetch(this.url + path, {
      method, headers: { 'Content-Type': 'application/json', 'x-api-key': this.key, ...(this.token ? { Authorization: 'Bearer ' + this.token } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || r.statusText);
    return j;
  }
  collections() { return this._req('GET', '/v1'); }
  collection(name) {
    const base = '/v1/' + name, self = this;
    return {
      add: (data) => self._req('POST', base, data),
      get: (id) => self._req('GET', `${base}/${id}`),
      set: (id, data) => self._req('PUT', `${base}/${id}`, data),      // replace (or create)
      update: (id, data) => self._req('PATCH', `${base}/${id}`, data), // merge
      delete: (id) => self._req('DELETE', `${base}/${id}`),
      list: (filters = {}) => self._req('GET', base + '?' + new URLSearchParams(filters)),
      // Realtime: onSnapshot(cb) -> cb({type:'added'|'modified'|'removed', doc}); returns unsubscribe()
      onSnapshot(cb) {
        const es = new EventSource(`${self.url}${base}/stream?key=${encodeURIComponent(self.key)}` + (self.token ? `&token=${self.token}` : ''));
        es.onmessage = (e) => cb(JSON.parse(e.data));
        return () => es.close();
      },
    };
  }
}
if (typeof module !== 'undefined') module.exports = MyDB;
