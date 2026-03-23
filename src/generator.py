"""
Générer des logs SSH synthétiques simulant un trafic réel mixte.

Ce module produit un fichier ``auth.log`` contenant à la fois du trafic
légitime (IPs internes connues, fort taux de succès) et du trafic
malveillant (IPs externes, campagne de credential stuffing concentrée
sur une fenêtre temporelle).

Utilisation typique en pipeline SOC :
    - Fournir une source de données reproductible pour tester les règles
      de détection sans dépendre d'un environnement de production.
    - Simuler des scénarios d'attaque réels (brute force, intrusion réussie)
      afin de valider les seuils d'alerte avant déploiement sur un SIEM.
"""

import random
from datetime import datetime, timedelta

# ---------------------------------------------------------------------------
# Classification des IPs — référentiel de confiance (Trust Model)
# ---------------------------------------------------------------------------

# IPs explicitement connues et autorisées (postes AD, serveurs internes).
# Équivalent d'une « watchlist allowed » dans Microsoft Sentinel.
IP_WHITELIST = [
    "10.0.0.5",      # Poste Alice - RH
    "10.0.0.12",     # Poste Bob - IT
    "192.168.1.50",  # Serveur backup
    "172.16.0.3",    # Serveur applicatif
]

# Préfixes CIDR considérés comme réseau interne (RFC 1918).
# Toute IP dont le préfixe correspond est classifiée « internal »,
# même si elle n'est pas dans la whitelist explicite.
INTERNAL_PREFIXES = ["10.", "192.168.", "172.16."]

# IPs attaquantes simulées provenant d'Internet (hors plages privées RFC 1918).
# Dans un SOC réel, ces IPs seraient enrichies via des flux CTI
# (ex. : VirusTotal, AbuseIPDB, MISP).
ATTACKER_IPS = [
    "185.234.219.10",
    "91.108.56.201",
    "45.33.32.156",
]

# Comptes ciblés par les tentatives de credential stuffing.
# « root » et « admin » sont des comptes privilégiés — leur ciblage
# constitue une règle de détection distincte (voir detector.py).
TARGET_USERS = ["root", "admin", "alice", "bob", "carol"]


def classify_ip(ip):
    """Classifier une adresse IP selon son niveau de confiance.

    Appliquer séquentiellement trois niveaux de classification :
    1. Whitelist explicite — IP connue et autorisée.
    2. Réseau interne — IP appartenant aux plages RFC 1918 configurées.
    3. Externe — toute autre IP, considérée non fiable par défaut.

    Parameters
    ----------
    ip : str
        Adresse IPv4 sous forme de chaîne (ex. : ``"10.0.0.5"``).

    Returns
    -------
    str
        ``"whitelist"``, ``"internal"`` ou ``"external"``.
    """
    if ip in IP_WHITELIST:
        return "whitelist"
    if any(ip.startswith(p) for p in INTERNAL_PREFIXES):
        return "internal"
    return "external"


def generate_ssh_logs(
    output_file="data/auth.log",
    n_events=600,
    attack_ratio=0.12,
):
    """Générer un fichier ``auth.log`` synthétique et réaliste.

    Mélanger du trafic légitime et malveillant dans un seul fichier trié
    chronologiquement — comme dans la réalité, où un analyste SOC ne peut
    pas distinguer a priori les deux flux sans règles de détection.

    Deux populations d'événements sont produites :

    * **Trafic normal** : IPs de la whitelist, taux de succès de 98 %,
      distribué aléatoirement sur une fenêtre de 2 heures.
    * **Trafic malveillant** : IPs externes, taux de succès de 2 %,
      concentré sur la fenêtre [base_time+1h, base_time+1h30]
      afin de simuler une campagne ciblée avec intervalles irréguliers
      (technique d'évasion courante pour contourner les règles de
      rate-limiting simples).

    Parameters
    ----------
    output_file : str, optional
        Chemin du fichier de sortie (par défaut ``"data/auth.log"``).
    n_events : int, optional
        Nombre total d'événements à générer (par défaut 600).
    attack_ratio : float, optional
        Proportion d'événements malveillants parmi le total
        (par défaut 0.12 soit 12 %).

    Returns
    -------
    None
        Écrire le fichier sur disque et afficher un résumé en console.

    Notes
    -----
    Le format de chaque ligne reproduit le format syslog standard
    utilisé par OpenSSH (``auth.log`` sous Debian/Ubuntu) :
    ``MMM DD HH:MM:SS server sshd[PID]: <message>``
    """
    lines = []
    base_time = datetime.now() - timedelta(hours=2)

    n_attacks = int(n_events * attack_ratio)   # ~72 événements suspects
    n_normal  = n_events - n_attacks           # ~528 événements légitimes

    # ------------------------------------------------------------------
    # Trafic normal — IPs internes connues
    # ------------------------------------------------------------------
    for _ in range(n_normal):
        ts   = base_time + timedelta(seconds=random.randint(0, 7000))
        ip   = random.choice(IP_WHITELIST)
        user = random.choice(TARGET_USERS)

        # Simuler un taux d'erreur humain de 2 % (faute de frappe, etc.)
        success = random.random() > 0.02
        if success:
            msg = f"Accepted password for {user} from {ip} port 22"
        else:
            msg = f"Failed password for {user} from {ip} port 22"

        lines.append((ts, f"{ts.strftime('%b %d %H:%M:%S')} server sshd[1234]: {msg}"))

    # ------------------------------------------------------------------
    # Trafic suspect — campagne de credential stuffing externe
    # Concentré sur 1 h → 1 h 30 pour simuler une vague d'attaque
    # ------------------------------------------------------------------
    attack_start = base_time + timedelta(hours=1)

    for i in range(n_attacks):
        # Intervalles irréguliers : technique d'évasion classique
        # visant à passer sous le seuil des règles de rate-limiting.
        ts   = attack_start + timedelta(seconds=i * random.randint(1, 8))
        ip   = random.choice(ATTACKER_IPS)
        user = random.choice(TARGET_USERS)

        # 2 % de succès simulé — modélise un credential stuffing
        # à partir d'une base de données de mots de passe compromis.
        success = random.random() < 0.02
        if success:
            msg = f"Accepted password for {user} from {ip} port 22"
        else:
            msg = f"Failed password for {user} from {ip} port 22"

        lines.append((ts, f"{ts.strftime('%b %d %H:%M:%S')} server sshd[1234]: {msg}"))

    # ------------------------------------------------------------------
    # Tri chronologique — obligatoire avant écriture
    # Dans un vrai SIEM, l'ingestion repose sur un timestamp normalisé.
    # ------------------------------------------------------------------
    lines.sort(key=lambda x: x[0])

    with open(output_file, "w") as f:
        for _, line in lines:
            f.write(line + "\n")

    # Rapport de génération — métriques clés pour valider la simulation
    external_events  = [l for l in lines if classify_ip(_extract_ip(l[1])) == "external"]
    success_external = [l for l in external_events if "Accepted" in l[1]]

    print(f"[+] {len(lines)} événements générés dans {output_file}")
    print(f"[+] Dont {len(external_events)} depuis IPs externes")
    print(f"[+] Dont {len(success_external)} connexions RÉUSSIES depuis IPs externes ← critique")


def _extract_ip(line):
    """Extraire l'adresse IP source d'une ligne de log SSH.

    Analyser la portion de texte située après le mot-clé ``"from "``
    pour isoler l'adresse IP. Fonction utilitaire à usage interne,
    utilisée uniquement pour produire le rapport de génération.

    Parameters
    ----------
    line : str
        Ligne brute du fichier ``auth.log``.

    Returns
    -------
    str
        Adresse IP extraite, ou chaîne vide si le motif est absent.
    """
    parts = line.split("from ")
    if len(parts) > 1:
        return parts[1].split(" ")[0]
    return ""


if __name__ == "__main__":
    generate_ssh_logs()