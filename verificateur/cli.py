"""Ligne de commande.

    python -m verificateur                       # vérifie un mot de passe (saisie masquée)
    python -m verificateur audit export.csv      # audite un export de gestionnaire de mots de passe
    python -m verificateur audit export.csv --hors-ligne
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from .audit import audit, read_export
from .pwned import PwnedChecker, PwnedError, split_hash
from .strength import evaluate

RISK_LABEL = {2: "URGENT", 1: "À améliorer", 0: "OK"}


def check_one(password: str, checker: PwnedChecker | None, show_hash: bool = False) -> None:
    s = evaluate(password)
    print(f"\nSolidité : {s.label} (environ 10^{len(str(int(s.guesses))) - 1} essais pour le deviner)")
    for problem in s.problems:
        print(f"  - {problem}")
    print("\nTemps pour le casser (en moyenne) :")
    for scenario, duration in s.crack_times().items():
        print(f"  {scenario:<42} {duration}")

    if checker is None:
        return
    prefix, suffix = split_hash(password)
    if show_hash:
        print(f"\nEmpreinte SHA-1 : {prefix}{suffix}")
        print(f"Envoyé au serveur : {prefix}   (gardé ici : {suffix})")
    try:
        seen = checker.times_seen(password)
    except PwnedError as err:
        print(f"\nVérification des fuites impossible : {err}")
        return
    if seen:
        print(f"\nCe mot de passe apparaît {seen:,} fois dans des fuites connues.".replace(",", " "))
        print("Ne l'utilise plus nulle part : il fait partie des listes que les attaquants testent en premier.")
    else:
        print("\nCe mot de passe n'apparaît dans aucune fuite connue de Have I Been Pwned.")


def cmd_check(args) -> int:
    checker = None if args.hors_ligne else PwnedChecker()
    print("Ton mot de passe ne s'affiche pas et n'est jamais envoyé : seuls 5 caractères de son empreinte partent.")
    while True:
        try:
            password = getpass.getpass("Mot de passe à vérifier (Entrée pour quitter) : ")
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not password:
            return 0
        check_one(password, checker, args.montrer_empreinte)
        print()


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
        print(f"{err}\nRelance avec --hors-ligne pour ne faire que les vérifications locales.", file=sys.stderr)
        return 2

    urgent = [a for a in accounts if a.risk == 2]
    weak = [a for a in accounts if a.strength.score <= 1]
    reused = [a for a in accounts if a.reused_with]
    breached = [a for a in accounts if a.breach_count]
    print(f"\n{len(accounts)} comptes analysés.")
    if checker is not None:
        print(f"  {len(breached)} mot(s) de passe trouvé(s) dans des fuites")
    print(f"  {len(weak)} mot(s) de passe faible(s)")
    print(f"  {len(reused)} compte(s) avec un mot de passe réutilisé")
    if checker is not None:
        print(f"  ({len(checker.requests_sent)} requête(s) envoyée(s), chacune ne contenant que 5 caractères d'empreinte)")

    print()
    for a in accounts:
        if a.risk == 0 and not args.tout:
            continue
        reasons = []
        if a.breach_count:
            reasons.append(f"vu {a.breach_count} fois dans des fuites")
        if a.strength.score <= 1:
            reasons.append(f"mot de passe {a.strength.label}")
        if a.reused_with:
            reasons.append("aussi utilisé sur " + ", ".join(sorted(set(a.reused_with))[:4]))
        who = f" ({a.user})" if a.user else ""
        print(f"[{RISK_LABEL[a.risk]:<11}] {a.site}{who}" + (" : " + " ; ".join(reasons) if reasons else ""))

    print("\nQue faire :")
    if urgent:
        print("  1. Change en priorité les comptes URGENT, en commençant par ta messagerie (elle permet de")
        print("     réinitialiser tous les autres comptes).")
    print("  - Un mot de passe différent par site, généré par ton gestionnaire de mots de passe.")
    print("  - Active la double authentification (application ou clé de sécurité) partout où c'est possible.")
    print(f"  - Supprime le fichier d'export dès que tu as fini : il contient tous tes mots de passe en clair.\n"
          f"    ({path.resolve()})")
    return 1 if urgent else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="verificateur",
                                description="Vérifie si tes mots de passe ont fuité et s'ils sont solides.")
    p.add_argument("--hors-ligne", action="store_true", help="n'interroge pas Have I Been Pwned (analyse locale seule)")
    sub = p.add_subparsers(dest="commande")
    v = sub.add_parser("verifier", help="vérifie des mots de passe saisis un par un (par défaut)")
    v.add_argument("--montrer-empreinte", action="store_true", help="affiche ce qui est envoyé au serveur")
    v.set_defaults(func=cmd_check)
    a = sub.add_parser("audit", help="audite un export CSV de gestionnaire de mots de passe ou de navigateur")
    a.add_argument("fichier")
    a.add_argument("--tout", action="store_true", help="affiche aussi les comptes sans problème")
    a.set_defaults(func=cmd_audit)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not getattr(args, "func", None):
        args.func, args.montrer_empreinte = cmd_check, False
    return args.func(args)
