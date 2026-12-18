"""Audit d'un export de gestionnaire de mots de passe (fichier CSV).

Bitwarden, Firefox, Chrome, Edge, KeePass, Proton Pass… savent tous exporter
les mots de passe en CSV. On repère automatiquement les colonnes utiles, puis
pour chaque compte on vérifie :
- si le mot de passe apparaît dans une fuite (k-anonymité, voir pwned.py) ;
- s'il est faible (voir strength.py) ;
- s'il est réutilisé sur plusieurs comptes.

Tout se passe en mémoire : rien n'est écrit sur le disque, et le rapport
n'affiche jamais les mots de passe en clair.
"""

from __future__ import annotations

import csv
import hashlib
import io
from collections import defaultdict
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .pwned import PwnedChecker
from .strength import Strength, evaluate

# Noms de colonnes possibles selon le logiciel qui a fait l'export
COLUMNS = {
    "site": ["name", "title", "titre", "nom", "url", "login_uri", "website", "origin_url"],
    "user": ["username", "login_username", "login", "user name", "user", "email", "identifiant", "utilisateur"],
    "password": ["password", "login_password", "mot de passe", "pass", "motdepasse"],
}


@dataclass
class Account:
    site: str
    user: str
    strength: Strength
    breach_count: int = 0
    reused_with: list[str] = field(default_factory=list)

    @property
    def risk(self) -> int:
        """0 = ok, 1 = à améliorer, 2 = urgent."""
        if self.breach_count:
            return 2
        if self.strength.score <= 1 or self.reused_with:
            return 1 + (self.strength.score == 0)
        return 0


def _find_column(header: list[str], kind: str) -> int | None:
    lowered = [h.strip().lower() for h in header]
    for candidate in COLUMNS[kind]:
        if candidate in lowered:
            return lowered.index(candidate)
    return None


def _site_label(value: str) -> str:
    if "://" in value:
        host = urlparse(value).hostname or value
        return host.removeprefix("www.")
    return value.strip() or "(sans nom)"


def read_export(content: str) -> list[tuple[str, str, str]]:
    """Renvoie une liste (site, utilisateur, mot de passe) à partir du contenu d'un CSV d'export."""
    sample = content[:2000]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(content), dialect))
    if not rows:
        raise ValueError("Le fichier est vide.")
    header = rows[0]
    col = {kind: _find_column(header, kind) for kind in COLUMNS}
    if col["password"] is None:
        raise ValueError("Colonne du mot de passe introuvable. En-têtes trouvés : " + ", ".join(header))
    entries = []
    for row in rows[1:]:
        if len(row) <= col["password"] or not row[col["password"]]:
            continue  # notes sécurisées, cartes bancaires… sans mot de passe
        site = row[col["site"]] if col["site"] is not None and col["site"] < len(row) else ""
        user = row[col["user"]] if col["user"] is not None and col["user"] < len(row) else ""
        entries.append((_site_label(site), user, row[col["password"]]))
    return entries


def audit(entries: list[tuple[str, str, str]], checker: PwnedChecker | None) -> list[Account]:
    """Analyse tous les comptes. checker=None : pas de vérification en ligne (mode hors ligne)."""
    by_password = defaultdict(list)
    for site, _, password in entries:
        # On regroupe par empreinte plutôt que par mot de passe, pour ne pas garder les mots de passe en clé
        by_password[hashlib.sha256(password.encode()).hexdigest()].append(site)

    accounts = []
    for site, user, password in entries:
        others = [s for s in by_password[hashlib.sha256(password.encode()).hexdigest()] if s != site]
        account = Account(site, user, evaluate(password), reused_with=others)
        if checker is not None:
            account.breach_count = checker.times_seen(password)
        accounts.append(account)
    accounts.sort(key=lambda a: (-a.risk, -a.breach_count, a.strength.score, a.site.lower()))
    return accounts
