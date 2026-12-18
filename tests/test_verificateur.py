"""Tests. Le service en ligne est remplacé par une fausse fonction : pas besoin d'internet.

    python -m pytest
"""

from pathlib import Path

from verificateur.audit import audit, read_export
from verificateur.cli import main
from verificateur.pwned import PwnedChecker, count_in_range, split_hash
from verificateur.strength import evaluate, human_duration

EXEMPLE = Path(__file__).parent.parent / "exemples" / "export_exemple.csv"


def fake_service(known: dict[str, int]):
    """Simule l'API : pour un préfixe, renvoie les suffixes connus, plus des lignes de rembourrage."""
    sent = []

    def fetch(prefix):
        sent.append(prefix)
        lines = ["0000000000000000000000000000000000A:0"]  # rembourrage, comme avec Add-Padding
        for password, count in known.items():
            p, s = split_hash(password)
            if p == prefix:
                lines.append(f"{s}:{count}")
        return "\r\n".join(lines)
    return fetch, sent


# ------------------------------------------------------------ k-anonymité

def test_split_hash_known_value():
    # SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    assert split_hash("password") == ("5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8")


def test_only_five_characters_leave_the_machine():
    fetch, sent = fake_service({"password": 9_000_000})
    checker = PwnedChecker(fetch)
    assert checker.times_seen("password") == 9_000_000
    assert sent == ["5BAA6"] and all(len(p) == 5 for p in sent)


def test_unknown_password_and_padding_lines():
    fetch, _ = fake_service({})
    assert PwnedChecker(fetch).times_seen("une phrase que personne n'a jamais utilisée") == 0
    assert count_in_range("0000000000000000000000000000000000A", "0000000000000000000000000000000000A:0") == 0


def test_same_prefix_asked_once():
    fetch, sent = fake_service({})
    checker = PwnedChecker(fetch)
    checker.times_seen("password")
    checker.times_seen("password")
    assert sent == ["5BAA6"]


# ------------------------------------------------------------ solidité

def test_classic_weak_passwords():
    for pw in ["password", "Azerty123!", "motdepasse", "aaaaaaaa", "Brest2004", "123456789"]:
        assert evaluate(pw).score <= 1, pw


def test_strong_passwords():
    assert evaluate("k7#Qm2!vZp9@xL").score == 4
    assert evaluate("correct-cheval-batterie-agrafe").score >= 3


def test_leetspeak_does_not_fool_it():
    assert evaluate("P@ssw0rd").score == 0
    pieces = evaluate("Tr0ub4dor&3").pieces
    assert pieces[0].kind == "mot probable"  # pas compté comme 9 caractères aléatoires


def test_explains_problems():
    problems = " ".join(evaluate("Anita2003!").problems)
    assert "date" in problems and "Longueur insuffisante" in problems


def test_human_duration():
    assert human_duration(0.5) == "instantané"
    assert human_duration(60) == "1 minute"
    assert human_duration(3600 * 24 * 365 * 2) == "2 ans"


# ------------------------------------------------------------ audit d'export

def test_read_various_exports():
    bitwarden = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n" \
                ",,login,Mail,,,,https://mail.example.com,me,secret1,\n,,note,Note,texte,,,,,,\n"
    firefox = '"url","username","password","httpRealm"\n"https://www.forum.example.org","me","secret2",""\n'
    keepass = '"Group","Title","Username","Password","URL"\n"Root","Banque","me","secret3","https://bank.example"\n'
    assert read_export(bitwarden) == [("Mail", "me", "secret1")]          # la note sans mot de passe est ignorée
    assert read_export(firefox) == [("forum.example.org", "me", "secret2")]
    assert read_export(keepass) == [("Banque", "me", "secret3")]


def test_audit_detects_reuse_breach_and_weakness():
    entries = read_export(EXEMPLE.read_text(encoding="utf-8"))
    fetch, _ = fake_service({"Azerty123!": 4321, "soleil": 120000})
    accounts = {a.site: a for a in audit(entries, PwnedChecker(fetch))}
    assert accounts["Messagerie"].breach_count == 4321 and accounts["Messagerie"].risk == 2
    assert accounts["Banque"].reused_with == ["Messagerie"]
    assert accounts["GitHub"].risk == 0


def test_report_never_prints_passwords(capsys):
    main(["--hors-ligne", "audit", str(EXEMPLE), "--tout"])
    out = capsys.readouterr().out
    for secret in ["Azerty123!", "soleil", "k7#Qm2", "Brest2004", "correct-cheval"]:
        assert secret not in out
