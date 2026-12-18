"""Évaluation de la solidité d'un mot de passe, entièrement en local.

L'idée n'est pas de compter les majuscules et les chiffres (« Azerty123! » coche
toutes les cases et se casse en quelques secondes), mais d'estimer combien
d'essais il faudrait à un attaquant qui connaît les habitudes des gens :
mots courants, suites de clavier, années, lettres remplacées par des chiffres…

On découpe le mot de passe en morceaux reconnus (un mot du dictionnaire, une
date, une suite…) et on estime pour chacun le nombre d'essais nécessaires.
Le reste est compté comme des caractères tirés au hasard.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

from .wordlist import COMMON_PASSWORDS, COMMON_WORDS

KEYBOARD_ROWS = ["azertyuiop", "qsdfghjklm", "wxcvbn", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})

# Vitesses d'attaque utilisées pour traduire un nombre d'essais en durée
SPEEDS = {
    "en ligne, site protégé": 10 / 3600,            # ~10 essais par heure avant blocage
    "en ligne, sans protection": 10,                # 10 essais par seconde
    "hors ligne, hachage lent (bcrypt)": 10_000,    # base volée, bien protégée
    "hors ligne, hachage rapide (MD5, SHA-1)": 10_000_000_000,  # base volée, mal protégée, une carte graphique
}


@dataclass
class Piece:
    text: str
    kind: str      # "mot de passe courant", "mot du dictionnaire", "suite de clavier", "répétition", "date", "aléatoire"
    guesses: float


@dataclass
class Strength:
    password_length: int
    guesses: float
    score: int                       # 0 (très faible) à 4 (très solide)
    pieces: list[Piece] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return ["très faible", "faible", "moyen", "solide", "très solide"][self.score]

    def crack_times(self) -> dict[str, str]:
        return {name: human_duration(self.guesses / 2 / speed) for name, speed in SPEEDS.items()}


def human_duration(seconds: float) -> str:
    if seconds < 1:
        return "instantané"
    for unit, size in [("siècles", 3600 * 24 * 365 * 100), ("ans", 3600 * 24 * 365), ("jours", 3600 * 24),
                       ("heures", 3600), ("minutes", 60), ("secondes", 1)]:
        if seconds >= size:
            value = seconds / size
            if unit == "siècles" and value > 1000:
                return "plus de 100 000 ans"
            value = round(value)
            return f"{value} {unit[:-1] if value == 1 and unit != 'ans' else unit}" if unit != "ans" or value > 1 else "1 an"
    return "instantané"


def charset_size(text: str) -> int:
    size = 0
    if re.search(r"[a-z]", text):
        size += 26
    if re.search(r"[A-Z]", text):
        size += 26
    if re.search(r"\d", text):
        size += 10
    if re.search(r"[^a-zA-Z0-9]", text):
        size += 33
    return max(size, 10)


def _find_pieces(password: str) -> list[Piece]:
    """Repère les morceaux « devinables », du plus long au plus court, sans chevauchement."""
    lower = password.lower()
    unleet = lower.translate(LEET)
    found: list[tuple[int, int, Piece]] = []
    taken = [False] * len(password)

    def add(start: int, end: int, kind: str, guesses: float):
        if end - start >= 3 and not any(taken[start:end]):
            for i in range(start, end):
                taken[i] = True
            found.append((start, end, Piece(password[start:end], kind, guesses)))

    n = len(password)
    for size in range(n, 2, -1):
        for start in range(0, n - size + 1):
            end = start + size
            chunk, plain = lower[start:end], unleet[start:end]
            caps = 2 if password[start:end] != chunk else 1                   # majuscules : à peine plus d'essais
            leet = 2 if plain != chunk else 1                                  # a -> @ : idem
            if chunk in COMMON_PASSWORDS or plain in COMMON_PASSWORDS:
                add(start, end, "mot de passe courant", (COMMON_PASSWORDS.get(chunk) or COMMON_PASSWORDS[plain]) * caps * leet)
            elif plain in COMMON_WORDS:
                add(start, end, "mot du dictionnaire", COMMON_WORDS[plain] * caps * leet)
            elif any(chunk in row or chunk in row[::-1] for row in KEYBOARD_ROWS):
                add(start, end, "suite de clavier", 50 * size)
            elif re.fullmatch(r"(.+?)\1+", chunk):
                add(start, end, "répétition", charset_size(chunk) ** len(re.fullmatch(r"(.+?)\1+", chunk).group(1)) * 3)
            elif re.fullmatch(r"(19|20)\d\d|(0[1-9]|[12]\d|3[01])(0[1-9]|1[0-2])((19|20)?\d\d)?", chunk):
                add(start, end, "date", 365 * 120)
            elif all(ord(b) - ord(a) == 1 for a, b in zip(chunk, chunk[1:])) or \
                    all(ord(a) - ord(b) == 1 for a, b in zip(chunk, chunk[1:])):
                add(start, end, "suite", 50 * size)

    # Ce qui reste est compté comme aléatoire, par blocs contigus
    i = 0
    while i < n:
        if taken[i]:
            i += 1
            continue
        j = i
        while j < n and not taken[j]:
            j += 1
        # Une suite de lettres prononçable (avec des voyelles) est sans doute un mot absent de notre petite
        # liste : un attaquant avec un vrai dictionnaire (~100 000 mots) la trouverait. On ne la compte donc pas
        # comme des lettres tirées au hasard, sinon une phrase de passe paraîtrait bien plus solide qu'elle ne l'est.
        # On découpe sur la version « dé-leetée » (Tr0ub4dor -> troubador), de même longueur que l'original.
        for m in re.finditer(r"[a-zà-ÿ]{4,}|[^a-zà-ÿ]+|[a-zà-ÿ]{1,3}", unleet[i:j]):
            s, e = i + m.start(), i + m.end()
            chunk = password[s:e]
            random_guesses = float(charset_size(chunk)) ** len(chunk)
            word = m.group(0)
            if len(word) >= 4 and re.search(r"[aeiouyéèà]", word) and not re.search(r"[^aeiouyéèà]{4,}|[^aeiouyéèàlrnsh]{3,}", word):
                caps = 2 if chunk != chunk.lower() else 1
                leet = 2 if m.group(0) != lower[s:e] else 1
                found.append((s, e, Piece(chunk, "mot probable", min(random_guesses, 100_000 * caps * leet))))
            else:
                found.append((s, e, Piece(chunk, "aléatoire", random_guesses)))
        i = j
    # Les morceaux aléatoires voisins sont fusionnés : « 7# » puis « Qm » forment un seul bloc aléatoire
    merged: list[Piece] = []
    for _, _, piece in sorted(found, key=lambda x: x[0]):
        if merged and piece.kind == "aléatoire" and merged[-1].kind == "aléatoire":
            text = merged[-1].text + piece.text
            merged[-1] = Piece(text, "aléatoire", float(charset_size(text)) ** len(text))
        else:
            merged.append(piece)
    return merged


def evaluate(password: str) -> Strength:
    pieces = _find_pieces(password)
    # Il faut deviner chaque morceau ET l'ordre dans lequel ils sont assemblés
    guesses = math.prod(p.guesses for p in pieces) * math.factorial(len(pieces)) if pieces else 1.0
    guesses = max(guesses, 1.0)

    exponent = math.log10(guesses)
    score = 0 if exponent < 6 else 1 if exponent < 9 else 2 if exponent < 12 else 3 if exponent < 15 else 4

    problems = []
    if len(password) < 12:
        problems.append(f"Trop court ({len(password)} caractères) : vise au moins 12, ou une phrase de passe.")
    kinds = {p.kind for p in pieces}
    if "mot de passe courant" in kinds:
        problems.append("Contient un mot de passe parmi les plus utilisés au monde.")
    if "mot du dictionnaire" in kinds:
        problems.append("Contient un mot courant : les attaquants testent les dictionnaires en premier.")
    if "suite de clavier" in kinds or "suite" in kinds:
        problems.append("Contient une suite (clavier, alphabet ou chiffres) facile à deviner.")
    if "date" in kinds:
        problems.append("Contient une date ou une année : souvent une date de naissance, facile à trouver.")
    if "répétition" in kinds:
        problems.append("Contient une répétition (aaa, 1212…).")
    if re.search(r"[A-Z]", password[:1]) and re.search(r"[\d!?.]+$", password) and score < 3:
        problems.append("Schéma très classique : majuscule au début, chiffres ou symbole à la fin.")
    return Strength(len(password), guesses, score, pieces, problems)
