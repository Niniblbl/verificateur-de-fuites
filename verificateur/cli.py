"""Ligne de commande.

    python -m verificateur                       # vérifie un mot de passe (saisie masquée)
    python -m verificateur audit export.csv      # audite un export de gestionnaire de mots de passe
    python -m verificateur audit export.csv --hors-ligne
"""

from __future__ import annotations

import argparse
import getpass
import math
import sys
from datetime import datetime
from pathlib import Path

from .audit import audit, read_export
from .pwned import PwnedChecker, PwnedError, split_hash
from .strength import evaluate

WIDTH = 78
RISK_LABEL = {2: "CRITIQUE", 1: "À CORRIGER", 0: "CONFORME"}
LEVEL_LABEL = ["TRÈS FAIBLE", "FAIBLE", "MOYEN", "SOLIDE", "TRÈS SOLIDE"]


def rule(char: str = "─") -> str:
    return char * WIDTH


def title(text: str) -> str:
    return f"{rule('═')}\n  {text}\n{rule('═')}"


def section(text: str) -> str:
    return f"\n  {text.upper()}\n  {'─' * len(text)}"


def field(label: str, value: str, width: int = 26) -> str:
    return f"  {label:<{width}}{value}"


def thousands(n: int) -> str:
    return f"{n:,}".replace(",", " ")


def scientific(x: float) -> str:
    exponent = int(math.log10(x)) if x >= 1 else 0
    return f"≈ {x / 10 ** exponent:.1f} × 10^{exponent}".replace(".", ",") if exponent >= 3 else f"≈ {x:.0f}"


def cut(text: str, size: int) -> str:
    return text if len(text) <= size else text[: size - 1] + "…"


# ---------------------------------------------------------------------------
# Vérification d'un mot de passe
# ---------------------------------------------------------------------------

def check_one(password: str, checker: PwnedChecker | None, show_hash: bool = False) -> None:
    s = evaluate(password)
    lines = ["", title("RÉSULTAT DE L'ANALYSE"), ""]
    lines.append(field("Niveau de sécurité", f"{LEVEL_LABEL[s.score]}  (score {s.score}/4)"))
    lines.append(field("Longueur", f"{s.password_length} caractères"))
    lines.append(field("Essais nécessaires", scientific(s.guesses)))

    seen, error = None, None
    if checker is not None:
        prefix, suffix = split_hash(password)
        try:
            seen = checker.times_seen(password)
        except PwnedError as err:
            error = str(err)
        if error:
            lines.append(field("Fuites connues", f"vérification impossible ({error})"))
        elif seen:
            lines.append(field("Fuites connues", f"COMPROMIS : présent {thousands(seen)} fois dans des fuites"))
        else:
            lines.append(field("Fuites connues", "aucune occurrence connue"))
        if show_hash:
            lines.append(field("Empreinte SHA-1", f"{prefix}{suffix}"))
            lines.append(field("Transmis au serveur", f"{prefix}  (les 35 autres caractères restent en local)"))
    else:
        lines.append(field("Fuites connues", "non vérifié (mode hors ligne)"))

    if s.problems:
        lines.append(section("Points faibles"))
        lines += [f"  • {p}" for p in s.problems]

    lines.append(section("Temps estimé pour le casser"))
    for scenario, duration in s.crack_times().items():
        lines.append(f"  {scenario[0].upper() + scenario[1:] + ' ':.<52} {duration}")

    lines.append(section("Recommandation"))
    if seen:
        lines.append("  Mot de passe compromis : à remplacer sur tous les comptes où il est utilisé.")
    elif s.score <= 2:
        lines.append("  À renforcer : privilégier une phrase de passe de plusieurs mots sans lien entre eux,")
        lines.append("  ou un mot de passe aléatoire généré par un gestionnaire de mots de passe.")
    else:
        lines.append("  Niveau satisfaisant. Veiller à ne pas le réutiliser sur un autre service.")
    lines += ["", rule()]
    print("\n".join(lines))


def cmd_check(args) -> int:
    checker = None if args.hors_ligne else PwnedChecker()
    print(title("VÉRIFICATEUR DE FUITES"))
    print("  La saisie est masquée. Le mot de passe n'est jamais transmis : seuls les 5 premiers")
    print("  caractères de son empreinte SHA-1 sont envoyés (méthode de k-anonymité).")
    while True:
        try:
            password = getpass.getpass("\n  Mot de passe à analyser (Entrée pour quitter) : ")
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not password:
            return 0
        check_one(password, checker, args.montrer_empreinte)


# ---------------------------------------------------------------------------
# Audit d'un export
# ---------------------------------------------------------------------------

def cmd_audit(args) -> int:
    path = Path(args.fichier)
    try:
        entries = read_export(path.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, ValueError) as err:
        print(f"Lecture impossible : {err}", file=sys.stderr)
        return 2
    checker = None if args.hors_ligne else PwnedChecker()
    try:
        accounts = audit(entries, checker)
    except PwnedError as err:
        print(f"{err}\nRelancer avec --hors-ligne pour n'effectuer que les vérifications locales.", file=sys.stderr)
        return 2

    breached = [a for a in accounts if a.breach_count]
    weak = [a for a in accounts if a.strength.score <= 1]
    reused = [a for a in accounts if a.reused_with]
    ok = [a for a in accounts if a.risk == 0]

    out = ["", title("RAPPORT D'AUDIT DES MOTS DE PASSE"), ""]
    out.append(field("Fichier analysé", path.name))
    out.append(field("Date", f"{datetime.now():%d/%m/%Y à %H:%M}"))
    out.append(field("Comptes analysés", str(len(accounts))))
    out.append(field("Vérification des fuites", "Have I Been Pwned (k-anonymité)" if checker else "désactivée (hors ligne)"))

    out.append(section("Synthèse"))
    if checker is not None:
        out.append(field("Compromis (fuites)", str(len(breached)), 30))
    out.append(field("Faibles", str(len(weak)), 30))
    out.append(field("Réutilisés", str(len(reused)), 30))
    out.append(field("Conformes", str(len(ok)), 30))

    shown = [a for a in accounts if args.tout or a.risk > 0]
    out.append(section("Détail par compte, par ordre de priorité"))
    if not shown:
        out.append("  Aucun problème détecté.")
    else:
        out.append(f"  {'PRIORITÉ':<12}{'COMPTE':<20}{'IDENTIFIANT':<20}CONSTATS")
        for a in shown:
            findings = []
            if a.breach_count:
                findings.append(f"compromis ({thousands(a.breach_count)} occ.)")
            if a.strength.score <= 1:
                findings.append(a.strength.label)
            if a.reused_with:
                findings.append("réutilisé : " + ", ".join(sorted(set(a.reused_with))[:3]))
            out.append(f"  {RISK_LABEL[a.risk]:<12}{cut(a.site, 18):<20}{cut(a.user or '-', 18):<20}"
                       f"{' · '.join(findings) or '-'}")

    out.append(section("Plan d'action"))
    step = 1
    if breached or any(a.risk == 2 for a in accounts):
        out.append(f"  {step}. Remplacer en priorité les mots de passe classés CRITIQUE, en commençant par la")
        out.append("     messagerie, qui permet de réinitialiser les autres comptes.")
        step += 1
    if reused:
        out.append(f"  {step}. Attribuer un mot de passe unique à chaque service.")
        step += 1
    out.append(f"  {step}. Générer les nouveaux mots de passe avec un gestionnaire de mots de passe.")
    out.append(f"  {step + 1}. Activer l'authentification à deux facteurs sur les comptes qui le permettent.")
    out.append(f"  {step + 2}. Supprimer le fichier d'export, qui contient l'ensemble des mots de passe en clair :")
    out.append(f"     {path.resolve()}")

    out.append(section("Confidentialité"))
    if checker is not None:
        out.append(f"  {len(checker.requests_sent)} requête(s) envoyée(s), contenant chacune 5 caractères d'empreinte.")
    out.append("  Aucun mot de passe n'a été affiché, transmis ni enregistré.")
    out += ["", rule()]
    print("\n".join(out))
    return 1 if any(a.risk == 2 for a in accounts) else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="verificateur",
                                description="Vérifie si des mots de passe ont fuité et évalue leur solidité.")
    p.add_argument("--hors-ligne", action="store_true", help="n'interroge pas Have I Been Pwned (analyse locale seule)")
    sub = p.add_subparsers(dest="commande")
    v = sub.add_parser("verifier", help="analyse des mots de passe saisis un par un (par défaut)")
    v.add_argument("--montrer-empreinte", action="store_true", help="affiche ce qui est transmis au serveur")
    v.set_defaults(func=cmd_check)
    a = sub.add_parser("audit", help="audite un export CSV de gestionnaire de mots de passe ou de navigateur")
    a.add_argument("fichier")
    a.add_argument("--tout", action="store_true", help="affiche aussi les comptes conformes")
    a.set_defaults(func=cmd_audit)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not getattr(args, "func", None):
        args.func, args.montrer_empreinte = cmd_check, False
    return args.func(args)
