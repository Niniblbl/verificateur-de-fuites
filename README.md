# Password Leak Checker

![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![Tests](https://img.shields.io/badge/tests-pytest-informational)

*Version française : [README.fr.md](README.fr.md)*

A command-line tool that answers two questions: **has this password appeared in a data breach?** and **how strong is it really?** It can also audit every password exported from a password manager or a web browser in a single run.

Passwords **never leave the machine**. Breach lookups rely on the *k-anonymity* model of the Have I Been Pwned *Pwned Passwords* API.

## Features

- **Breach check.** Checks a password against the hundreds of millions of passwords exposed in known breaches, without ever sending it.
- **Strength assessment.** Estimates how many guesses an attacker would need, and how long that would take in four realistic scenarios.
- **Vault audit.** Reads CSV exports from Bitwarden, Firefox, Chrome, Edge, KeePass and others, then flags breached, weak and **reused** passwords, ranked by priority.
- **Privacy by design.** Input is masked, passwords are never printed, logged or written to disk, and an offline mode is available.
- **No third-party dependencies**: the Python standard library only.

## How the breach check preserves privacy

```
  Local machine                                         api.pwnedpasswords.com
  ─────────────                                         ──────────────────────
  password: "password"
        │ SHA-1, computed locally
        ▼
  5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
  └─┬─┘ └──────────────┬──────────────────┘
    │                  └── never sent
    │
    └──── "5BAA6" ─────────────────────────────────►   look up every hash
                                                       starting with 5BAA6
    ◄──── ~800 suffixes with breach counts ─────────
          1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824
          ...
        │
        ▼
  match the suffix locally → seen 9,545,824 times
```

- Only the first **5 characters** of the SHA-1 hash are sent. Hundreds of different passwords share that prefix, so the server cannot tell which one is being checked.
- The `Add-Padding` header asks the server to pad every response to a similar size. Someone watching the network traffic cannot infer the prefix from the response size.
- Each prefix is requested only once per audit. The `--montrer-empreinte` option displays exactly what is transmitted.

## How strength is assessed

Counting uppercase letters, digits and symbols is misleading: `Azerty123!` ticks every box and falls instantly. The tool instead models how attackers actually guess. It splits the password into recognisable patterns and estimates the number of guesses each one requires:

| Pattern | Example | Why it is weak |
|---|---|---|
| Common password | `azerty123`, `soleil`, `P@ssw0rd` | tried first in every attack |
| Dictionary word | `Brest`, `maison` | dictionary attacks |
| Keyboard or alphabetical sequence | `azerty`, `1234`, `abcd` | predictable |
| Date or year | `2004`, `150903` | often a birth date |
| Repetition | `aaaa`, `1212` | almost no entropy |

Character substitutions (`a → @`, `o → 0`) are detected, because they add almost nothing. The resulting number of guesses is then converted into a time to crack under four scenarios: a rate-limited online service, an unprotected online service, a stolen database hashed with bcrypt, and a stolen database hashed with MD5 or SHA-1 and attacked with a GPU.

## Installation

```bash
git clone https://github.com/Niniblbl/verificateur-de-fuites.git
cd verificateur-de-fuites
```

Python 3.10 or later is the only requirement.

## Usage

```bash
# Check passwords one at a time (masked input)
python -m verificateur

# Show exactly what is sent to the API
python -m verificateur verifier --montrer-empreinte

# Audit a password manager or browser export
python -m verificateur audit export.csv

# Local checks only (strength and reuse), no network access
python -m verificateur --hors-ligne audit export.csv
```

The interface and reports are in French.

### Single password report

```
══════════════════════════════════════════════════════════════════════════════
  RÉSULTAT DE L'ANALYSE
══════════════════════════════════════════════════════════════════════════════

  Niveau de sécurité        FAIBLE  (score 1/4)
  Longueur                  9 caractères
  Essais nécessaires        ≈ 1,6 × 10^7
  Fuites connues            aucune occurrence connue

  POINTS FAIBLES
  ──────────────
  • Longueur insuffisante (9 caractères) : 12 caractères minimum recommandés.
  • Contient un mot du dictionnaire, testé en priorité lors des attaques.
  • Contient une date ou une année, souvent liée à une information personnelle.

  TEMPS ESTIMÉ POUR LE CASSER
  ───────────────────────────
  En ligne, site protégé ............................. 90 ans
  En ligne, sans protection .......................... 9 jours
  Hors ligne, hachage lent (bcrypt) .................. 13 minutes
  Hors ligne, hachage rapide (MD5, SHA-1) ............ instantané
```

### Audit report

```
  SYNTHÈSE
  ────────
  Compromis (fuites)            3
  Faibles                       4
  Réutilisés                    2
  Conformes                     2

  DÉTAIL PAR COMPTE, PAR ORDRE DE PRIORITÉ
  ────────────────────────────────────────
  PRIORITÉ    COMPTE              IDENTIFIANT         CONSTATS
  CRITIQUE    Banque              moi.banque          compromis (… occ.) · très faible · réutilisé : Messagerie
  CRITIQUE    Messagerie          moi@example.com     compromis (… occ.) · très faible · réutilisé : Banque
  À CORRIGER  Réseau social       pseudo42            faible

  PLAN D'ACTION
  ─────────────
  1. Remplacer en priorité les mots de passe classés CRITIQUE, en commençant par la
     messagerie, qui permet de réinitialiser les autres comptes.
  ...
```

Export columns are detected automatically, whichever tool produced the file. **Delete the export file once the audit is done**: it contains every password in plain text.

## Project structure

```
verificateur/
├── pwned.py      k-anonymity lookup against the Pwned Passwords API
├── strength.py   pattern detection, guess estimation and crack times
├── wordlist.py   common passwords and words (French and English)
├── audit.py      CSV export parsing, reuse detection, risk ranking
└── cli.py        command-line interface and reports
tests/            test suite (the API is mocked, so no network access is needed)
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

Among other things, the tests check that only a 5-character prefix ever reaches the network, and that no password appears in any report.

## Limitations and roadmap

- The built-in word lists are small. Loading a full dictionary or a list such as *rockyou* would make the estimates more accurate. For production use, Dropbox's *zxcvbn* library is the reference.
- Checking **email addresses** against breaches requires a paid Have I Been Pwned API key and is not included. It can be done manually on haveibeenpwned.com.
- Planned: a French passphrase generator.

## Author

**Anita Pessel**, Computer Science & Networks engineering student at ISEN Brest
[Interactive résumé](https://niniblbl.github.io/interractive_cv/) · [GitHub](https://github.com/Niniblbl)

Breach data provided by [Have I Been Pwned](https://haveibeenpwned.com/Passwords).
