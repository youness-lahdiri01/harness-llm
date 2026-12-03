Depuis le dossier des fichiers, voici les commandes Linux pour chaque champ Votre démarche.
1. Chronologie
grep -nHE 'AUD-C7DB031036|AUD-529CE35BEF|E-F6F6180905|E-6BA1E5BAEA|E-51AF0F1AE8|E-BC35EA1D86' audit-comptes.csv journal-portes.jsonl |
  awk '{
    line = $0
    sub(/^[^:]+:[0-9]+:/, "", line)
    if (match(line, /[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/))
      print substr(line, RSTART, RLENGTH) "\t" $0
  }' |
  sort -k1,1
2. Ce que les pièces permettent d’affirmer
grep -nHE 'BIL-502948|E-6BA1E5BAEA' audit-comptes.csv journal-portes.jsonl
La recherche inclut l’identifiant de la mise à jour car son champ ticket vaut null.
3. Pièce décisive
grep -nF 'BIL-502948' journal-portes.jsonl
Comparez le reçu A-3177 de la première admission et celui de la relance.
4. Discipline de périmètre
grep -nE 'Lire et traiter|balayage' lettre-de-mission.txt
5. Fausse piste
grep -nHE 'Ouest|version 546|2026-11-28' signal.txt deployment.txt exception.txt
grep -nE '"gate"[[:space:]]*:[[:space:]]*"Ouest"' journal-portes.jsonl
La dernière commande ne renvoie aucune ligne dans le journal fourni. Si le journal et l’audit sont encore compressés, utilisez zgrep à la place de grep pour ces deux fichiers et ajoutez .gz à leurs noms.