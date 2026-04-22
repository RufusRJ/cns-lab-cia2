/* ============================================================
   SECURE CHAT — script.js
   Cryptography & Network Security Lab Assignment
   
   This file demonstrates:
   - SHA-256 password hashing with salt (Web Crypto API)
   - Simulated Diffie-Hellman key exchange
   - AES-GCM encryption / decryption (Web Crypto API)
   - HMAC-based message integrity verification
   
   Everything runs in the browser — no backend required.
   ============================================================ */

// ──────────────────────────────────────────────
// 1. HARDCODED USER CREDENTIALS
//    In a real system these would live on a server.
//    The stored hash was pre-computed:
//      SHA-256( salt + "cyber123" )
// ──────────────────────────────────────────────
const VALID_USERNAME = 'admin';
const PASSWORD_SALT  = 'cns_lab_2025_salt';          // fixed salt for demo
// Pre-computed: SHA-256 of (salt + "cyber123")  — we compute it on first load
let STORED_HASH = '';

// ──────────────────────────────────────────────
// 2. HELPER — bytes ↔ hex strings
// ──────────────────────────────────────────────

/** Convert an ArrayBuffer to a hex string */
function bufToHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/** Convert a hex string to a Uint8Array */
function hexToBuf(hex) {
  const bytes = [];
  for (let i = 0; i < hex.length; i += 2) {
    bytes.push(parseInt(hex.substr(i, 2), 16));
  }
  return new Uint8Array(bytes);
}

/** Convert ArrayBuffer to Base64 string (for displaying ciphertext) */
function bufToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  bytes.forEach(b => binary += String.fromCharCode(b));
  return btoa(binary);
}

// ──────────────────────────────────────────────
// 3. SHA-256 HASHING (Web Crypto API)
//    SHA-256 is a one-way hash function that produces
//    a fixed 256-bit (32-byte) digest from any input.
//    We prepend a "salt" to the password before hashing
//    to defend against rainbow-table attacks.
// ──────────────────────────────────────────────

/**
 * Hash a password with a salt using SHA-256.
 * @param {string} password  — plaintext password
 * @param {string} salt      — random salt value
 * @returns {Promise<string>} hex-encoded hash
 */
async function hashPassword(password, salt) {
  // Combine salt + password and encode to bytes
  const encoder = new TextEncoder();
  const data = encoder.encode(salt + password);

  // Use SubtleCrypto to compute SHA-256 digest
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);

  // Return the hash as a hex string
  return bufToHex(hashBuffer);
}

// ──────────────────────────────────────────────
// 4. DIFFIE-HELLMAN KEY EXCHANGE (Simplified)
//    Diffie-Hellman allows two parties to agree on a
//    shared secret over an insecure channel.
//
//    Simplified version using small numbers for clarity:
//      p = large prime,  g = generator
//      Client picks private key a, computes A = g^a mod p
//      Server picks private key b, computes B = g^b mod p
//      Shared secret = B^a mod p  =  A^b mod p
//
//    We use BigInt for modular exponentiation.
// ──────────────────────────────────────────────

/** Modular exponentiation: (base^exp) mod mod */
function modPow(base, exp, mod) {
  base = BigInt(base); exp = BigInt(exp); mod = BigInt(mod);
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp % 2n === 1n) result = (result * base) % mod;
    exp = exp / 2n;
    base = (base * base) % mod;
  }
  return result;
}

/**
 * Simulate Diffie-Hellman key exchange.
 * Returns an object with public keys and the shared secret.
 */
function simulateDiffieHellman() {
  // Public parameters (small prime for demo — real DH uses 2048-bit primes)
  const p = 104729n;   // a safe-ish prime
  const g = 5n;        // generator

  // Client generates a random private key
  const clientPrivate = BigInt(Math.floor(Math.random() * 50000) + 2);
  // Server generates a random private key
  const serverPrivate = BigInt(Math.floor(Math.random() * 50000) + 2);

  // Public keys: A = g^a mod p,  B = g^b mod p
  const clientPublic = modPow(g, clientPrivate, p);
  const serverPublic = modPow(g, serverPrivate, p);

  // Shared secret: both sides compute the same value
  // Client computes: B^a mod p
  // Server computes: A^b mod p
  const sharedSecret = modPow(serverPublic, clientPrivate, p);

  return {
    p: p.toString(),
    g: g.toString(),
    clientPrivate: clientPrivate.toString(),
    serverPrivate: serverPrivate.toString(),
    clientPublic: clientPublic.toString(),
    serverPublic: serverPublic.toString(),
    sharedSecret: sharedSecret.toString()
  };
}

// ──────────────────────────────────────────────
// 5. AES-GCM ENCRYPTION / DECRYPTION
//    AES (Advanced Encryption Standard) in GCM mode
//    provides both confidentiality and authenticity.
//    We derive a CryptoKey from the DH shared secret
//    using SHA-256, then use it for AES-256-GCM.
// ──────────────────────────────────────────────

/** Derive an AES-GCM CryptoKey from the numeric shared secret */
async function deriveAESKey(sharedSecret) {
  const encoder = new TextEncoder();
  // Hash the shared secret to get 256 bits of key material
  const keyMaterial = await crypto.subtle.digest(
    'SHA-256',
    encoder.encode(sharedSecret)
  );

  // Import the raw bytes as an AES-GCM key
  return crypto.subtle.importKey(
    'raw',
    keyMaterial,
    { name: 'AES-GCM' },
    false,              // not extractable
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt a plaintext message using AES-256-GCM.
 * Returns { ciphertext: base64, iv: hex }
 */
async function encryptMessage(plaintext, aesKey) {
  const encoder = new TextEncoder();
  // GCM requires a unique 12-byte IV for every encryption
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const cipherBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv },
    aesKey,
    encoder.encode(plaintext)
  );

  return {
    ciphertext: bufToBase64(cipherBuffer),
    iv: bufToHex(iv)
  };
}

/**
 * Decrypt a ciphertext (base64) back to plaintext.
 */
async function decryptMessage(ciphertextB64, ivHex, aesKey) {
  // Decode base64 → ArrayBuffer
  const binaryStr = atob(ciphertextB64);
  const bytes = new Uint8Array(binaryStr.length);
  for (let i = 0; i < binaryStr.length; i++) {
    bytes[i] = binaryStr.charCodeAt(i);
  }

  const iv = hexToBuf(ivHex);

  const plainBuffer = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv },
    aesKey,
    bytes
  );

  return new TextDecoder().decode(plainBuffer);
}

// ──────────────────────────────────────────────
// 6. HMAC — Message Integrity
//    HMAC (Hash-based Message Authentication Code)
//    ensures a message has not been tampered with.
//    We use HMAC-SHA-256 with the shared AES key material.
// ──────────────────────────────────────────────

/** Import key material for HMAC-SHA-256 */
async function deriveHMACKey(sharedSecret) {
  const encoder = new TextEncoder();
  const keyMaterial = await crypto.subtle.digest(
    'SHA-256',
    encoder.encode(sharedSecret)
  );
  return crypto.subtle.importKey(
    'raw',
    keyMaterial,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

/** Compute HMAC-SHA-256 digest of a message */
async function computeHMAC(message, hmacKey) {
  const encoder = new TextEncoder();
  const sig = await crypto.subtle.sign('HMAC', hmacKey, encoder.encode(message));
  return bufToHex(sig);
}

/** Verify HMAC digest */
async function verifyHMAC(message, hmacHex, hmacKey) {
  const computed = await computeHMAC(message, hmacKey);
  return computed === hmacHex;
}

// ──────────────────────────────────────────────
// 7. APPLICATION STATE
// ──────────────────────────────────────────────
let dhParams  = null;   // Diffie-Hellman result
let aesKey    = null;   // AES CryptoKey
let hmacKey   = null;   // HMAC CryptoKey
let currentUser = '';

// Simulated "server" auto-replies
const SERVER_REPLIES = [
  "Connection secure. AES-256 channel established.",
  "Roger that. Message integrity verified via HMAC.",
  "Acknowledged. All cryptographic handshakes passed.",
  "Copy. Encrypted payload received and decrypted.",
  "Secure channel active. Standing by for next transmission.",
  "Hash verified — no tampering detected.",
  "Data received. Diffie-Hellman shared secret intact.",
  "Transmission confirmed. Proceeding with encrypted comms."
];

// ──────────────────────────────────────────────
// 8. DOM REFERENCES
// ──────────────────────────────────────────────
const loginScreen    = document.getElementById('login-screen');
const chatScreen     = document.getElementById('chat-screen');
const loginForm      = document.getElementById('login-form');
const usernameInput  = document.getElementById('username');
const passwordInput  = document.getElementById('password');
const authDetails    = document.getElementById('auth-details');
const authPassword   = document.getElementById('auth-password');
const authSalt       = document.getElementById('auth-salt');
const authHash       = document.getElementById('auth-hash');
const authStoredHash = document.getElementById('auth-stored-hash');
const authResult     = document.getElementById('auth-result');
const chatUsername    = document.getElementById('chat-username');
const messagesContainer = document.getElementById('messages');
const messageInput   = document.getElementById('message-input');
const sendBtn        = document.getElementById('send-btn');
const logoutBtn      = document.getElementById('logout-btn');
const proceedBtn     = document.getElementById('proceed-btn');

// Key panel elements
const keyPrime       = document.getElementById('key-prime');
const keyGenerator   = document.getElementById('key-generator');
const keyClientPriv  = document.getElementById('key-client-priv');
const keyClientPub   = document.getElementById('key-client-pub');
const keyServerPriv  = document.getElementById('key-server-priv');
const keyServerPub   = document.getElementById('key-server-pub');
const keyShared      = document.getElementById('key-shared');
const keyAES         = document.getElementById('key-aes');

// ──────────────────────────────────────────────
// 9. INITIALIZATION — pre-compute stored hash
// ──────────────────────────────────────────────
(async () => {
  STORED_HASH = await hashPassword('cyber123', PASSWORD_SALT);
})();

// ──────────────────────────────────────────────
// 10. LOGIN HANDLER
// ──────────────────────────────────────────────
loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();

  const username = usernameInput.value.trim();
  const password = passwordInput.value;

  // Compute hash of entered password
  const enteredHash = await hashPassword(password, PASSWORD_SALT);

  // Display authentication details
  authPassword.textContent  = password;
  authSalt.textContent      = PASSWORD_SALT;
  authHash.textContent      = enteredHash;
  authStoredHash.textContent = STORED_HASH;
  authDetails.classList.remove('hidden');

  // Check credentials
  const success = (username === VALID_USERNAME && enteredHash === STORED_HASH);

  if (success) {
    authResult.className = 'auth-result success';
    authResult.innerHTML = '✅ Authentication Successful — hashes match!';

    currentUser = username;

    // Show the Proceed button so user can review auth details first
    proceedBtn.classList.remove('hidden');
  } else {
    authResult.className = 'auth-result failure';
    authResult.innerHTML = '❌ Authentication Failed — hash mismatch or wrong username.';
  }
});

// Proceed button — user clicks after reviewing auth details
proceedBtn.addEventListener('click', () => initChat());

// ──────────────────────────────────────────────
// 11. CHAT INITIALIZATION
//     Performs DH key exchange and derives keys
// ──────────────────────────────────────────────
async function initChat() {
  // 1) Simulate Diffie-Hellman key exchange
  dhParams = simulateDiffieHellman();

  // 2) Derive AES and HMAC keys from the shared secret
  aesKey  = await deriveAESKey(dhParams.sharedSecret);
  hmacKey = await deriveHMACKey(dhParams.sharedSecret);

  // 3) Populate key panel
  keyPrime.textContent      = dhParams.p;
  keyGenerator.textContent  = dhParams.g;
  keyClientPriv.textContent = dhParams.clientPrivate;
  keyClientPub.textContent  = dhParams.clientPublic;
  keyServerPriv.textContent = dhParams.serverPrivate;
  keyServerPub.textContent  = dhParams.serverPublic;
  keyShared.textContent     = dhParams.sharedSecret;

  // Show the hashed AES key material (SHA-256 of shared secret)
  const encoder = new TextEncoder();
  const aesRaw = await crypto.subtle.digest('SHA-256', encoder.encode(dhParams.sharedSecret));
  keyAES.textContent = bufToHex(aesRaw);

  // 4) Show chat UI
  chatUsername.textContent = currentUser;
  loginScreen.style.display = 'none';
  chatScreen.style.display  = 'flex';

  // Focus input
  messageInput.focus();
}

// ──────────────────────────────────────────────
// 12. SEND MESSAGE
// ──────────────────────────────────────────────
async function sendMessage() {
  const text = messageInput.value.trim();
  if (!text) return;
  messageInput.value = '';

  // --- Encrypt ---
  const { ciphertext, iv } = await encryptMessage(text, aesKey);

  // --- Decrypt (simulate receiving) ---
  const decrypted = await decryptMessage(ciphertext, iv, aesKey);

  // --- HMAC (integrity) ---
  const hmacDigest = await computeHMAC(text, hmacKey);
  const hmacValid  = await verifyHMAC(decrypted, hmacDigest, hmacKey);

  // --- SHA-256 message digest ---
  const msgHash = await hashPassword(text, '');  // plain SHA-256 (empty salt)

  // Build user message block
  appendMessage({
    sender: 'user',
    original: text,
    ciphertext,
    iv,
    decrypted,
    hmac: hmacDigest,
    hmacValid,
    hash: msgHash
  });

  // --- Simulate server reply after a short delay ---
  setTimeout(async () => {
    const reply = SERVER_REPLIES[Math.floor(Math.random() * SERVER_REPLIES.length)];
    const enc   = await encryptMessage(reply, aesKey);
    const dec   = await decryptMessage(enc.ciphertext, enc.iv, aesKey);
    const rHmac = await computeHMAC(reply, hmacKey);
    const rValid = await verifyHMAC(dec, rHmac, hmacKey);
    const rHash  = await hashPassword(reply, '');

    appendMessage({
      sender: 'server',
      original: reply,
      ciphertext: enc.ciphertext,
      iv: enc.iv,
      decrypted: dec,
      hmac: rHmac,
      hmacValid: rValid,
      hash: rHash
    });
  }, 800 + Math.random() * 700);
}

// Send on button click or Enter
sendBtn.addEventListener('click', sendMessage);
messageInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') sendMessage();
});

// ──────────────────────────────────────────────
// 13. RENDER MESSAGE + CRYPTO CARD
// ──────────────────────────────────────────────
function appendMessage(data) {
  const block = document.createElement('div');
  block.className = 'message-block';

  const isSent = data.sender === 'user';
  const senderLabel = isSent ? currentUser : '🖥 Server';
  const now = new Date().toLocaleTimeString();

  block.innerHTML = `
    <!-- Chat Bubble -->
    <div class="bubble ${isSent ? 'sent' : 'received'}">
      ${escapeHtml(data.original)}
      <div class="meta">${senderLabel} · ${now}</div>
    </div>

    <!-- Cryptographic Details (collapsible) -->
    <div class="crypto-card">
      <div class="crypto-card-header" onclick="toggleCrypto(this)">
        <span>🔐 Cryptographic Details</span>
        <span class="toggle-icon">▼</span>
      </div>
      <div class="crypto-card-body">
        <div class="crypto-row">
          <div class="crypto-label">Original Message</div>
          <div class="crypto-value original">${escapeHtml(data.original)}</div>
        </div>
        <div class="crypto-row">
          <div class="crypto-label">AES-256-GCM Ciphertext (Base64)</div>
          <div class="crypto-value encrypted">${data.ciphertext}</div>
        </div>
        <div class="crypto-row">
          <div class="crypto-label">Initialization Vector (IV)</div>
          <div class="crypto-value encrypted">${data.iv}</div>
        </div>
        <div class="crypto-row">
          <div class="crypto-label">Decrypted Message</div>
          <div class="crypto-value decrypted">${escapeHtml(data.decrypted)}</div>
        </div>
        <div class="crypto-row">
          <div class="crypto-label">SHA-256 Message Digest</div>
          <div class="crypto-value hash">${data.hash}</div>
        </div>
        <div class="crypto-row">
          <div class="crypto-label">HMAC-SHA-256</div>
          <div class="crypto-value hmac">${data.hmac}</div>
        </div>
        <div class="crypto-row">
          <div class="crypto-label">Integrity Check</div>
          <div class="crypto-value ${data.hmacValid ? 'match' : 'mismatch'}">
            ${data.hmacValid ? '✅ HMAC Verified — message integrity intact' : '❌ HMAC Mismatch — possible tampering'}
          </div>
        </div>
      </div>
    </div>
  `;

  messagesContainer.appendChild(block);
  messagesContainer.scrollTop = messagesContainer.scrollHeight;
}

/** Toggle crypto card open/close */
function toggleCrypto(header) {
  header.classList.toggle('open');
  const body = header.nextElementSibling;
  body.style.display = body.style.display === 'none' ? 'block' : 'none';
}

/** Basic HTML escaping to prevent XSS */
function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

// ──────────────────────────────────────────────
// 14. LOGOUT
// ──────────────────────────────────────────────
logoutBtn.addEventListener('click', () => {
  // Reset state
  dhParams = null;
  aesKey   = null;
  hmacKey  = null;
  currentUser = '';
  messagesContainer.innerHTML = '';
  usernameInput.value = '';
  passwordInput.value = '';
  authDetails.classList.add('hidden');
  proceedBtn.classList.add('hidden');

  // Switch screens
  chatScreen.style.display  = 'none';
  loginScreen.style.display = 'flex';
});
