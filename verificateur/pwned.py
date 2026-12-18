"""Vérifie si un mot de passe apparaît dans une fuite connue, sans jamais l'envoyer.

On interroge l'API « Pwned Passwords » de Have I Been Pwned avec la méthode
de k-anonymité :

1. on calcule l'empreinte SHA-1 du mot de passe, ici, sur la machine ;
2. on n'envoie que les 5 premiers caractères de cette empreinte (le « préfixe ») ;
3. le serveur renvoie toutes les empreintes connues qui commencent par ce préfixe
   (plusieurs centaines) avec le nombre de fois où chacune a été vue ;
4. on cherche nous-mêmes la fin de notre empreinte dans cette liste.

Le serveur ne voit donc jamais ni le mot de passe, ni son empreinte complète :
il sait seulement qu'on s'intéresse à l'un des centaines de mots de passe
qui partagent ce préfixe.
"""

from __future__ import annotations

import hashlib
import urllib.error
import urllib.request

API = "https://api.pwnedpasswords.com/range/"
USER_AGENT = "verificateur-de-fuites (projet etudiant)"


class PwnedError(RuntimeError):
    pass


def sha1_hex(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def split_hash(password: str) -> tuple[str, str]:
    """Renvoie (préfixe envoyé au serveur, suffixe gardé en local)."""
    digest = sha1_hex(password)
    return digest[:5], digest[5:]


def fetch_range(prefix: str, timeout: int = 10) -> str:
    """Récupère la liste des suffixes connus pour un préfixe.

    L'en-tête Add-Padding demande au serveur d'ajouter de fausses entrées pour que
    toutes les réponses aient à peu près la même taille : quelqu'un qui observe le
    réseau ne peut pas deviner le préfixe à la taille de la réponse.
    """
    request = urllib.request.Request(API + prefix, headers={"User-Agent": USER_AGENT, "Add-Padding": "true"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        raise PwnedError(f"Le service a répondu {err.code}. Réessaie dans un moment.") from err
    except (urllib.error.URLError, TimeoutError) as err:
        raise PwnedError("Impossible de joindre api.pwnedpasswords.com. Vérifie ta connexion internet.") from err


def count_in_range(suffix: str, body: str) -> int:
    """Cherche notre suffixe dans la réponse « SUFFIXE:NOMBRE » (une ligne par empreinte)."""
    for line in body.splitlines():
        candidate, _, count = line.strip().partition(":")
        if candidate.upper() == suffix:
            return int(count or 0)  # les entrées de rembourrage ont un nombre de 0
    return 0


class PwnedChecker:
    """Vérifie plusieurs mots de passe en ne demandant chaque préfixe qu'une fois."""

    def __init__(self, fetch=fetch_range):
        self._fetch = fetch          # remplaçable dans les tests, pour ne pas dépendre d'internet
        self._cache: dict[str, str] = {}
        self.requests_sent: list[str] = []  # ce qui est réellement parti sur le réseau (pour le montrer)

    def times_seen(self, password: str) -> int:
        prefix, suffix = split_hash(password)
        if prefix not in self._cache:
            self._cache[prefix] = self._fetch(prefix)
            self.requests_sent.append(prefix)
        return count_in_range(suffix, self._cache[prefix])
