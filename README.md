# Hill / OBE Matrix Cipher (ALIN Final Project)

Python implementation of an extended Hill Cipher using elementary row operations (OBE - Operasi Baris Elementer) to derive an invertible key matrix from a password. Provides both CLI and Streamlit GUI.

## Features
- Password-derived 3x3 key matrix (mod 26) with deterministic OBE transformations
- Encryption & Decryption (round-trip verified)
- Streamlit interface with key matrix & vector inspection
- Simple CLI usage

## Quick Start

### CLI
```bash
python main.py encrypt "HELLO WORLD" mypassword
python main.py decrypt <ciphertext> mypassword
```

### Streamlit GUI
```bash
streamlit run streamlit_app.py
```

## How It Works
1. Hash password with SHA-256.
2. Fill initial 3x3 matrix from hash bytes modulo 26.
3. Apply deterministic elementary row operations using hash bytes until matrix is invertible (gcd(det,26)=1).
4. Encrypt blocks of 3 letters: C = K * P (mod 26).
5. Decrypt using modular inverse K^{-1} via Gauss-Jordan over Z_26.

## Limitations / Notes
- Educational only; Hill variants are vulnerable to known-plaintext attacks.
- Non-alphabet characters are stripped; padding 'X' added as needed.
- Do not use for real security.

## Roadmap
- Vector mode enhancements.
- Report & PPT (methodology, security analysis, performance).

## License
Internal academic project.