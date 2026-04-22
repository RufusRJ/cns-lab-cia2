# 🔐 SecureChat — Cryptography & Network Security Lab

A **frontend-only** secure chat application that visually demonstrates core cryptography concepts. Built for a CNS lab assignment — no backend, no frameworks, just HTML + CSS + JavaScript.

## 🚀 Live Demo

Open `index.html` in any modern browser, or visit the [GitHub Pages deployment](https://rufusrj.github.io/cns-lab-cia2/).

**Login credentials:** `admin` / `cyber123`

---

## 📚 Cryptography Theory Behind the Implementation

This application implements several core cryptographic primitives. Here is the theoretical background for each concept simulated in this project:

### 1. Password Hashing & Salting (SHA-256)
* **What it is:** SHA-256 (Secure Hash Algorithm 256-bit) is a cryptographic hash function that outputs a fixed-length 256-bit (32-byte) digest.
* **Theory:** A secure hash function must be **deterministic** (same input always yields same output), **one-way** (computationally infeasible to reverse the hash to find the plaintext), and **collision-resistant** (hard to find two different inputs that yield the same hash).
* **Why we use a Salt:** If two users have the same password, a standard hash would look identical, making it vulnerable to Rainbow Table attacks (pre-computed hash directories). A "salt" is a random, unique string appended to the password *before* hashing. This ensures identical passwords yield completely different hashes.
* **In this app:** Used during login. The app computes `SHA-256(salt + password)` and verifies it against the expected hash.

### 2. Key Exchange (Diffie-Hellman)
* **What it is:** A mathematical method for two parties to safely agree on a shared secret key over a public, insecure channel.
* **Theory:** Based on the mathematical difficulty of computing discrete logarithms. 
  1. Both parties agree on a large prime modulus ($p$) and a generator base ($g$).
  2. **Client** picks private key $a$ and sends public key $A = g^a \pmod p$.
  3. **Server** picks private key $b$ and sends public key $B = g^b \pmod p$.
  4. The shared secret is derived independently: **Client** computes $B^a \pmod p$ and **Server** computes $A^b \pmod p$. Both calculations miraculously result in the exact same number.
* **In this app:** Shown in the left sidebar. The app simulates this math (using Javascript `BigInt`) to derive a shared numeric secret, which is then hashed via SHA-256 to create an AES key.

### 3. Symmetric Encryption (AES-256-GCM)
* **What it is:** Advanced Encryption Standard (AES) is a symmetric block cipher. "Symmetric" means the exact same key used to encrypt the data must be used to decrypt it.
* **Theory (GCM Mode):** Galois/Counter Mode (GCM) is an authenticated encryption algorithm. It transforms the block-cipher into a stream-cipher and simultaneously generates a MAC (Message Authentication Code). It requires an Initialisation Vector (IV) — a random number ensuring the same plaintext encrypts to a different ciphertext every time.
* **In this app:** Every chat message is encrypted using the derived DH key before "sending". The UI displays the original message, the Base-64 Ciphertext, the random IV, and the decrypted result.

### 4. Message Integrity (HMAC-SHA-256)
* **What it is:** Hash-based Message Authentication Code. It checks if the data has been tampered with (integrity) and verifies it came from the correct sender (authenticity).
* **Theory:** Standard hashing just proves what the data is. But an attacker could intercept data, alter it, and recalculate the hash. HMAC solves this by blending a secret key into the hashing process: `Hash(Key + Hash(Key + Message))`. Only someone with the shared secret key can compute a valid HMAC for a message.
* **In this app:** For every message, an HMAC digest is computed and displayed. The receiver (simulated) independently computes the HMAC and compares it, ensuring a "✅ Integrity Intact" status.

---

## 📋 Features

### 1. Authentication (Simulated)
- Login form with hardcoded credentials
- Password hashed with SHA-256 + salt
- Displays: entered password, salt, computed hash, stored hash, match result

### 2. Chat System
- Chat-like interface with message bubbles
- Simulated server auto-replies (no real backend)
- Dark hacker-style UI with neon green accents

### 3. Encryption / Decryption
- Every message is AES-256-GCM encrypted before "sending"
- Decrypted on the same page to simulate server response
- Displays: original → ciphertext (Base64) → IV → decrypted plaintext

### 4. Key Exchange
- Diffie-Hellman parameters displayed in a sidebar panel
- Shows: prime (p), generator (g), client/server keys, shared secret
- Shared secret is used to derive the AES encryption key

### 5. Data Integrity
- HMAC-SHA-256 computed for every message
- SHA-256 message digest displayed
- Integrity verification result shown (✅ / ❌)

## 📁 Project Structure

```
├── index.html    # Page structure — login form, chat UI, DH key panel
├── style.css     # Dark hacker theme with neon accents & scanlines
├── script.js     # All crypto logic (SHA-256, AES, DH, HMAC) — fully commented
└── README.md
```

## 🛠️ How to Run

1. Clone this repository
2. Open `index.html` in a browser
3. Login with `admin` / `cyber123`
4. Send messages to see live encryption, decryption, and integrity checks

> No server, no dependencies, no build step — works offline and on GitHub Pages.

## 📚 Technologies Used

- **HTML5** — semantic structure
- **CSS3** — custom dark theme, animations, responsive layout
- **JavaScript (ES6+)** — Web Crypto API, BigInt for DH math
- **Google Fonts** — Share Tech Mono, Inter
