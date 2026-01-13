
```markdown
# file-crypt

**Secure streaming file encryption/decryption tool**  
using **XChaCha20-Poly1305** + **Argon2id** — written in Rust

![Rust](https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
![GitHub stars](https://img.shields.io/github/stars/YOUR_USERNAME/file-crypt?style=social)

**file-crypt** is a fast, secure, and memory-efficient command-line tool for encrypting and decrypting files of **any size** (including very large files like videos or backups) using modern cryptography:

- Authenticated encryption: **XChaCha20-Poly1305**
- Password-based key derivation: **Argon2id** (memory-hard, resistant to GPU attacks)
- Streaming processing — very low memory usage
- Stores original filename and size
- Progress bar for long operations
- Overwrite protection & verbose mode

Perfect for protecting personal files, backups, or sensitive documents locally.

## Features

- Works with files of **any size** (GBs or TBs) — streaming/chunked processing
- Modern cryptography: XChaCha20-Poly1305 + Argon2id
- Stores original filename and exact file size in header
- Beautiful progress bar with ETA (via indicatif)
- Safe overwrite protection (asks before overwriting)
- Verbose mode (`-v`) for detailed output
- Very simple usage

## Installation

### From source (recommended)

```bash
# Clone the repository
git clone https://github.com/pratikdevelop/file-crypt.git
cd file-crypt

# Build & install globally (or just run with cargo run)
cargo install --path .
```

Now you can use it as `file-crypt` from any terminal.

### Quick one-liner (if you have cargo)

```bash
cargo install file-crypt --git https://github.com/pratikdevelop/file-crypt.git
```

## Usage

### Encrypt a file

```bash
# Basic encryption (creates file.enc)
file-crypt encrypt secret.txt

# Custom output name
file-crypt encrypt vacation.mp4 -o vacation.secure

# With verbose output
file-crypt encrypt big_backup.zip -v
```

### Decrypt a file

```bash
# Basic decryption (restores original name if possible)
file-crypt decrypt secret.txt.enc

# Custom output name
file-crypt decrypt vacation.secure -o vacation_restored.mp4

# Verbose mode shows original name & size
file-crypt decrypt big_backup.zip.enc -v
```

## Why this tool?

- **Open source & auditable** — MIT licensed
- **No cloud** — everything stays on your machine
- **Modern crypto** — no outdated algorithms
- **Large files friendly** — constant memory usage
- **Beautiful UX** — progress bars & clear messages

## Security Notes

This tool uses state-of-the-art cryptography but is **not formally audited**.  
Use for **personal** or **non-critical** data.  
For high-security needs — consider professional audit or tools like **age**, **rclone crypt**, or **VeraCrypt**.

Always use a **strong password**!

## Support Development 💙

If you find `file-crypt` useful, please consider supporting the project!

### GitHub Sponsors

[![Sponsor with GitHub](https://img.shields.io/badge/Sponsor-%E2%9D%A4%20GitHub%20Sponsors-ff69b4.svg?style=for-the-badge&logo=github)](https://github.com/sponsors/YOUR_USERNAME)

Your support helps me:
- Add new features
- Improve security
- Maintain the project
- Release future GUI version (Tauri)

Even **$1–$5** makes a huge difference!

### Other ways to help

- ⭐ Star the repository
- Share with friends
- Report bugs / suggest features
- Submit pull requests

Thank you for your support! 🙏

## License

MIT © 2026 Pratik raut

Made with ❤️ and Rust
```