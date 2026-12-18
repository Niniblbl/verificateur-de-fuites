"""Petites listes intégrées : les mots de passe les plus courants et des mots usuels (français et anglais).

Le rang sert d'estimation du nombre d'essais : un attaquant teste les plus courants en premier.
Pour aller plus loin, on pourrait charger une vraie liste (rockyou, liste de mots du français…).
"""

COMMON_PASSWORDS = {w: rank for rank, w in enumerate("""
123456 password 123456789 12345678 12345 qwerty abc123 azerty 111111 1234567 password1 1234567890 123123 000000 iloveyou 1234 qwerty123 dragon sunshine princess letmein 654321 monkey 27653 1qaz2wsx 123321 football baseball welcome login admin solo starwars master hello freedom whatever qazwsx trustno1 passw0rd shadow superman batman michael jordan jennifer hunter ashley bailey charlie loveme azertyuiop motdepasse soleil doudou chouchou marseille loulou nicolas camille bonjour coucou jetaime 123soleil football1 password123 azerty123 qwertyuiop 1q2w3e4r 1q2w3e 987654321 666666 121212 7777777 159753 asdfgh zxcvbnm pokemon naruto minecraft fortnite liverpool chelsea arsenal barcelona juventus chocolate cookie
""".split(), start=1)}

COMMON_WORDS = {w: rank * 10 for rank, w in enumerate("""
amour bonjour soleil maison chat chien france paris brest bretagne ecole famille ami amie enfant bebe coeur vie mer plage montagne voiture football musique danse fleur rose bleu rouge vert noir blanc jaune orange lune etoile ciel nuage pluie neige hiver ete printemps automne lundi mardi mercredi jeudi vendredi samedi dimanche janvier fevrier mars avril mai juin juillet aout septembre octobre novembre decembre manon lea emma chloe camille sarah julie marie anna lucas hugo louis nathan thomas nicolas pierre paul jean anita sophie laura clara alice lola jade ines louise love baby angel summer winter spring autumn monday friday dragon tiger lion eagle wolf bear monkey horse star moon sun sky blue red green black white silver gold purple apple banana cherry lemon money power secret hello welcome master admin user guest test root login pass password word computer internet google facebook samsung windows linux system network server office work school home family friend happy lucky magic music dance party game player soccer hockey tennis basket rugby guitar piano coffee pizza pasta cheese chocolate cookie princess prince king queen hero ninja pirate captain doctor team club city country world forever always never nothing everything someone
""".split(), start=1)}
