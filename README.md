# 🔐 SecureChat — Cryptography & Network Security Lab

A **frontend-only** secure chat application that visually demonstrates core cryptography concepts. Built for a CNS lab assignment — no backend, no frameworks, just HTML + CSS + JavaScript.

## 🚀 Live Demo

Open `index.html` in any modern browser, or visit the [GitHub Pages deployment](https://rufusrj.github.io/cns-lab-cia2/).

**Login credentials:** `admin` / `cyber123`

## 🔑 Cryptography Concepts Demonstrated

| Concept | Implementation |
|---------|---------------|
| **SHA-256 Hashing** | Password hashed with salt using Web Crypto API (`crypto.subtle.digest`) |
| **AES-256-GCM Encryption** | Messages encrypted/decrypted using `crypto.subtle.encrypt` / `decrypt` |
| **Diffie-Hellman Key Exchange** | Simulated with modular exponentiation (BigInt) to derive a shared secret |
| **HMAC-SHA-256** | Message integrity verified using `crypto.subtle.sign` / `verify` |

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
