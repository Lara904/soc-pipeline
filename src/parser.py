"""
Parser du fichier ``auth.log`` SSH vers un DataFrame pandas structuré.

Transformer les lignes brutes du journal d'authentification Linux en un
tableau exploitable par les moteurs de détection. Cette étape correspond
à la phase de **normalisation** dans un pipeline SIEM : convertir des
données hétérogènes en un schéma uniforme (timestamp, statut, utilisateur,
IP, catégorie d'IP).

Dans Microsoft Sentinel, cette étape est réalisée par les parsers KQL
(tables ``CommonSecurityLog`` ou ``Syslog`` → ``imAuthentication``).
Ce module en est l'équivalent Python standalone.
"""

import re
import pandas as pd
from datetime import datetime

# Réutiliser la fonction de classification définie dans generator.py
# pour garantir la cohérence du référentiel de confiance dans tout le pipeline.
from generator import classify_ip


def parse_auth_log(filepath):
    """Parser un fichier ``auth.log`` SSH et retourner un DataFrame structuré.

    Lire le fichier ligne par ligne, extraire les champs pertinents via
    une expression régulière, enrichir chaque événement avec sa
    classification d'IP, puis retourner l'ensemble sous forme de DataFrame
    pandas prêt à l'emploi pour la détection d'anomalies.

    Schéma du DataFrame retourné :

    +-----------+---------+---------+------------------+----------+
    | timestamp | status  | user    | ip               | ip_type  |
    +===========+=========+=========+==================+==========+
    | datetime  | str     | str     | str              | str      |
    +-----------+---------+---------+------------------+----------+

    * ``timestamp`` : objet ``datetime`` avec l'année courante forcée
      (format syslog ne contient pas l'année).
    * ``status``    : ``"Accepted"`` ou ``"Failed"``.
    * ``user``      : nom du compte ciblé.
    * ``ip``        : adresse IPv4 source de la tentative.
    * ``ip_type``   : ``"whitelist"``, ``"internal"`` ou ``"external"``.

    Parameters
    ----------
    filepath : str
        Chemin vers le fichier ``auth.log`` à analyser.

    Returns
    -------
    pandas.DataFrame
        DataFrame de N lignes × 5 colonnes, où N est le nombre de lignes
        du fichier correspondant au motif SSH attendu.

    Notes
    -----
    Les lignes ne correspondant pas au motif regex (ex. : messages système
    autres que SSH, lignes vides) sont silencieusement ignorées — comportement
    identique au fonctionnement d'un parser SIEM qui filtre sur le ``EventID``.
    """
    # Motif regex pour les événements d'authentification SSH OpenSSH.
    # Groupe 1 : date syslog (ex. : "Mar 22 13:09:44")
    # Groupe 2 : statut     (ex. : "Accepted" ou "Failed")
    # Groupe 3 : utilisateur (ex. : "root")
    # Groupe 4 : IP source   (ex. : "185.234.219.10")
    pattern = r"(\w{3}\s+\d+\s+\d+:\d+:\d+).*?: (\w+) password for (\S+) from (\S+) port"

    events = []

    with open(filepath, "r") as f:
        for line in f:
            # Ignorer les lignes ne correspondant pas au format attendu
            match = re.search(pattern, line)
            if not match:
                continue

            # Extraire les quatre champs capturés
            timestamp_str = match.group(1)  # ex. : "Mar 22 13:09:44"
            status        = match.group(2)  # "Accepted" ou "Failed"
            user          = match.group(3)  # ex. : "root"
            ip            = match.group(4)  # ex. : "185.234.219.10"

            # Convertir la chaîne de date en objet datetime.
            # Le format syslog standard ne contient pas l'année :
            # forcer l'année courante pour permettre les comparaisons temporelles.
            timestamp = datetime.strptime(timestamp_str, "%b %d %H:%M:%S")
            timestamp = timestamp.replace(year=datetime.now().year)

            # Enrichir l'événement avec la classification d'IP
            # (étape d'enrichissement — équivalent d'un lookup table dans Sentinel)
            ip_type = classify_ip(ip)

            events.append({
                "timestamp": timestamp,
                "status":    status,
                "user":      user,
                "ip":        ip,
                "ip_type":   ip_type,
            })

    # Construire le DataFrame final à partir de la liste de dicts.
    # Structure résultante : 600 dicts → tableau de 600 lignes × 5 colonnes.
    return pd.DataFrame(events)


if __name__ == "__main__":
    df = parse_auth_log("data/auth.log")
    print(df.head(10))
    print(f"\n{len(df)} événements parsés")
    print(df["ip_type"].value_counts())
    df.to_csv("data/parsed.csv", index=False)
    print("Sauvegardé dans data/parsed.csv")