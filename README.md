# Vérificateur de fuites

Un petit outil en Python qui répond à deux questions : **est-ce que mon mot de passe a déjà fuité ?** et **est-ce qu'il est vraiment solide ?** Il sait aussi auditer d'un coup tous les mots de passe exportés d'un gestionnaire ou d'un navigateur.

Le mot de passe **ne quitte jamais la machine**. C'est tout l'intérêt du projet.

## Pourquoi

En testant des outils OSINT sur mes propres pseudos, je me suis demandé ce qu'on pouvait trouver sur moi, et surtout si mes mots de passe traînaient dans des fuites. Le site Have I Been Pwned permet de le vérifier. Mais taper son mot de passe sur un site, même sérieux, c'est justement ce qu'on apprend à ne pas faire. J'ai donc voulu comprendre comment vérifier un mot de passe **sans le donner à personne**.

## Comment on vérifie sans envoyer le mot de passe

L'outil utilise la méthode de **k-anonymité** de l'API Pwned Passwords :

```
  Ton PC                                               api.pwnedpasswords.com
  ──────                                               ──────────────────────
  mot de passe : "password"
        │ SHA-1 (calculé ici)
        ▼
  5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
  └─┬─┘ └──────────────┬──────────────────┘
    │                  └── reste ici
    │
    └──── « 5BAA6 » ────────────────────────────►   cherche les empreintes
                                                    qui commencent par 5BAA6
    ◄──── ~800 suffixes + nombre de fuites ──────
          1E4C9B93F3F0682250B6CF8331B7EE68FD8:9 545 824
          1E4E1E8A6C3C2D8F04A2E46E3B1A8C7C2B9:3
          ...
        │
        ▼
  on cherche notre suffixe dans la liste, ici, sur le PC
  → vu 9 545 824 fois dans des fuites
```

Le serveur ne reçoit que 5 caractères d'empreinte, que partagent des centaines de mots de passe différents. Il ne peut donc pas savoir lequel on teste. En plus, l'en-tête `Add-Padding` lui demande d'ajouter de fausses entrées pour que toutes les réponses aient la même taille. Quelqu'un qui espionnerait le réseau ne peut alors rien deviner non plus.

Pour voir exactement ce qui part sur le réseau : `python -m verificateur verifier --montrer-empreinte`.

## Comment on mesure la solidité

Compter les majuscules, les chiffres et les symboles ne marche pas : `Azerty123!` coche toutes les cases et se casse instantanément. L'outil raisonne plutôt comme un attaquant qui connaît les habitudes des gens. Il découpe le mot de passe en morceaux reconnaissables :

| Morceau | Exemple | Pourquoi c'est facile |
|---|---|---|
| mot de passe courant | `azerty123`, `soleil`, `P@ssw0rd` | testés en tout premier |
| mot du dictionnaire | `Brest`, `maison` | les attaques par dictionnaire |
| suite de clavier ou d'alphabet | `azerty`, `1234`, `abcd` | prévisibles |
| date ou année | `2004`, `150903` | souvent une date de naissance |
| répétition | `aaaa`, `1212` | quasiment rien à deviner |

Il estime ensuite le nombre d'essais nécessaires et le traduit en durée selon 4 situations : un site qui bloque après quelques essais, un site sans protection, une base volée bien protégée (bcrypt) et une base volée mal protégée (MD5 ou SHA-1, avec une carte graphique). Les remplacements du type `a → @` ou `o → 0` sont reconnus : ils n'apportent presque rien.

```
Solidité : faible (environ 10^7 essais pour le deviner)
  - Trop court (9 caractères) : vise au moins 12, ou une phrase de passe.
  - Contient un mot courant : les attaquants testent les dictionnaires en premier.
  - Contient une date ou une année : souvent une date de naissance, facile à trouver.

Temps pour le casser (en moyenne) :
  en ligne, site protégé                     90 ans
  en ligne, sans protection                  9 jours
  hors ligne, hachage lent (bcrypt)          13 minutes
  hors ligne, hachage rapide (MD5, SHA-1)    instantané
```

Les durées sont des ordres de grandeur, pas des valeurs exactes. Elles montrent surtout l'écart énorme entre un mot de passe « qui a l'air compliqué » et une vraie phrase de passe.

## Utilisation

Python 3.10 ou plus, rien à installer.

```bash
# Vérifier des mots de passe un par un (la saisie est masquée)
python -m verificateur

# Auditer tous les mots de passe d'un export (Bitwarden, Firefox, Chrome, Edge, KeePass…)
python -m verificateur audit export.csv

# Sans connexion : seulement la solidité et la réutilisation
python -m verificateur --hors-ligne audit export.csv
```

Sur l'export d'exemple :

```
6 comptes analysés.
  2 mot(s) de passe trouvé(s) dans des fuites
  4 mot(s) de passe faible(s)
  2 compte(s) avec un mot de passe réutilisé

[URGENT     ] Messagerie (moi@example.com) : vu ... fois dans des fuites ; aussi utilisé sur Banque
[URGENT     ] Banque (moi.banque) : vu ... fois dans des fuites ; aussi utilisé sur Messagerie
...
```

L'audit repère tout seul les colonnes, quel que soit le logiciel qui a fait l'export. Il ne demande chaque préfixe qu'une seule fois, et n'affiche **jamais** les mots de passe. N'oublie pas de supprimer le fichier d'export à la fin : il contient tout en clair.

## Organisation

```
verificateur/pwned.py      k-anonymité et appel à l'API
verificateur/strength.py   découpage du mot de passe, estimation des essais et des durées
verificateur/wordlist.py   mots de passe et mots courants (français et anglais)
verificateur/audit.py      lecture des exports CSV, réutilisation, classement par risque
verificateur/cli.py        ligne de commande
tests/                     tests (sans connexion : l'API est simulée)
```

## Tests

```bash
pip install pytest
python -m pytest
```

Ils vérifient notamment qu'une seule chaîne de 5 caractères part sur le réseau, et qu'aucun mot de passe n'apparaît dans le rapport d'audit.

## Limites et idées

- Les listes de mots intégrées sont petites. Avec une vraie liste (rockyou, un dictionnaire français complet), l'estimation serait plus juste. Pour un usage sérieux, la bibliothèque zxcvbn de Dropbox est la référence.
- La vérification des **adresses e-mail** dans les fuites demande une clé payante de Have I Been Pwned. En attendant, on peut la faire à la main sur haveibeenpwned.com.
- Une idée pour la suite : un petit générateur de phrases de passe en français.

---

Anita Pessel · [mon CV](https://niniblbl.github.io/interractive_cv/)
