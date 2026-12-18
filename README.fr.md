# Vérificateur de fuites

![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![Dépendances](https://img.shields.io/badge/d%C3%A9pendances-aucune-brightgreen) ![Tests](https://img.shields.io/badge/tests-pytest-informational)

*English version: [README.md](README.md)*

Outil en ligne de commande qui répond à deux questions : **ce mot de passe figure-t-il dans une fuite de données ?** et **est-il réellement solide ?** Il peut aussi auditer en une seule fois tous les mots de passe exportés d'un gestionnaire de mots de passe ou d'un navigateur.

Les mots de passe **ne quittent jamais la machine**. La recherche dans les fuites repose sur le modèle de *k-anonymité* de l'API *Pwned Passwords* de Have I Been Pwned.

## Fonctionnalités

- **Vérification des fuites.** Compare un mot de passe aux centaines de millions de mots de passe exposés dans des fuites connues, sans jamais l'envoyer.
- **Évaluation de la solidité.** Estime le nombre d'essais nécessaires à un attaquant, et le temps correspondant dans quatre scénarios réalistes.
- **Audit d'un coffre-fort.** Lit les exports CSV de Bitwarden, Firefox, Chrome, Edge, KeePass et d'autres outils, puis signale les mots de passe compromis, faibles et **réutilisés**, classés par priorité.
- **Confidentialité dès la conception.** La saisie est masquée, les mots de passe ne sont jamais affichés, journalisés ni enregistrés, et un mode hors ligne est disponible.
- **Aucune dépendance externe** : uniquement la bibliothèque standard de Python.

## Une vérification qui préserve la confidentialité

```
  Machine locale                                        api.pwnedpasswords.com
  ──────────────                                        ──────────────────────
  mot de passe : "password"
        │ SHA-1, calculé localement
        ▼
  5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
  └─┬─┘ └──────────────┬──────────────────┘
    │                  └── jamais transmis
    │
    └──── « 5BAA6 » ───────────────────────────────►   recherche des empreintes
                                                       commençant par 5BAA6
    ◄──── ~800 suffixes avec leur nombre de fuites ─
          1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824
          ...
        │
        ▼
  comparaison locale du suffixe → vu 9 545 824 fois
```

- Seuls les **5 premiers caractères** de l'empreinte SHA-1 sont transmis. Des centaines de mots de passe différents partagent ce préfixe : le serveur ne peut pas savoir lequel est vérifié.
- L'en-tête `Add-Padding` demande au serveur de compléter chaque réponse pour qu'elles aient toutes une taille similaire. Une personne qui observe le réseau ne peut pas déduire le préfixe de la taille de la réponse.
- Chaque préfixe n'est demandé qu'une fois par audit. L'option `--montrer-empreinte` affiche exactement ce qui est transmis.

## Évaluation de la solidité

Compter les majuscules, les chiffres et les symboles est trompeur : `Azerty123!` coche toutes les cases et se casse instantanément. L'outil reproduit plutôt la façon dont les attaquants procèdent. Il découpe le mot de passe en motifs reconnaissables et estime le nombre d'essais que chacun demande :

| Motif | Exemple | Pourquoi c'est faible |
|---|---|---|
| Mot de passe courant | `azerty123`, `soleil`, `P@ssw0rd` | testé en premier dans toute attaque |
| Mot du dictionnaire | `Brest`, `maison` | attaques par dictionnaire |
| Suite de clavier ou d'alphabet | `azerty`, `1234`, `abcd` | prévisible |
| Date ou année | `2004`, `150903` | souvent une date de naissance |
| Répétition | `aaaa`, `1212` | quasiment aucune entropie |

Les substitutions de caractères (`a → @`, `o → 0`) sont reconnues, car elles n'apportent presque rien. Le nombre d'essais obtenu est ensuite converti en temps de cassage selon quatre scénarios : service en ligne avec limitation des tentatives, service en ligne sans protection, base volée hachée avec bcrypt, et base volée hachée en MD5 ou SHA-1 attaquée avec une carte graphique.

## Installation

```bash
git clone https://github.com/Niniblbl/verificateur-de-fuites.git
cd verificateur-de-fuites
```

Seul Python 3.10 ou une version ultérieure est nécessaire.

## Utilisation

```bash
# Vérifier des mots de passe un par un (saisie masquée)
python -m verificateur

# Afficher exactement ce qui est envoyé à l'API
python -m verificateur verifier --montrer-empreinte

# Auditer un export de gestionnaire de mots de passe ou de navigateur
python -m verificateur audit export.csv

# Vérifications locales uniquement (solidité et réutilisation), sans accès réseau
python -m verificateur --hors-ligne audit export.csv
```

### Rapport pour un mot de passe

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

### Rapport d'audit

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

Les colonnes de l'export sont détectées automatiquement, quel que soit l'outil qui a produit le fichier. **Supprimez le fichier d'export une fois l'audit terminé** : il contient tous les mots de passe en clair.

## Structure du projet

```
verificateur/
├── pwned.py      recherche par k-anonymité via l'API Pwned Passwords
├── strength.py   détection des motifs, estimation des essais et des temps de cassage
├── wordlist.py   mots de passe et mots courants (français et anglais)
├── audit.py      lecture des exports CSV, détection de la réutilisation, classement par risque
└── cli.py        interface en ligne de commande et rapports
tests/            tests (l'API est simulée : aucun accès réseau nécessaire)
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

Les tests vérifient notamment que seul un préfixe de 5 caractères transite sur le réseau, et qu'aucun mot de passe n'apparaît dans les rapports.

## Limites et évolutions prévues

- Les listes de mots intégrées sont réduites. Charger un dictionnaire complet ou une liste comme *rockyou* rendrait les estimations plus précises. Pour un usage en production, la bibliothèque *zxcvbn* de Dropbox fait référence.
- La vérification des **adresses e-mail** nécessite une clé payante de l'API Have I Been Pwned et n'est pas incluse. Elle peut se faire manuellement sur haveibeenpwned.com.
- Prévu : un générateur de phrases de passe en français.

## Auteure

**Anita Pessel**, étudiante ingénieure en informatique et réseaux à l'ISEN Brest
[CV interactif](https://niniblbl.github.io/interractive_cv/) · [GitHub](https://github.com/Niniblbl)

Données de fuites fournies par [Have I Been Pwned](https://haveibeenpwned.com/Passwords).
