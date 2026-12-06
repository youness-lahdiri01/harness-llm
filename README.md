# Harness LLM

Harness LLM est un assistant d’investigation en cybersécurité écrit en Python. Il peut examiner des captures HTTP, analyser des journaux et aider à la revue de code. Selon les intégrations que tu actives, il peut aussi consulter les avis de sécurité d’OSV pour des dépendances ou interroger VirusTotal sur un fichier. Tu choisis le périmètre et les outils. Un modèle local propose des appels, le programme les exécute et conserve les résultats pour que tu puisses vérifier le rapport.

## Premier essai en PowerShell

Il faut **Python 3.11 ou plus récent**. La démo utilise uniquement la bibliothèque standard de Python et les fichiers d’exemple du dépôt. Si tu viens de cloner le projet, ouvre PowerShell dans le dossier qui contient `pyproject.toml`.

```powershell
python --version
python -m cyber_harness --demo
```

La démo fonctionne sans Ollama. Elle cherche le mot `failed` dans [auth.log](examples/artifacts/auth.log). Tu devrais voir `E0001 search_text: ok`, un rapport qui compte **trois lignes** et le statut `completed`. La ligne `Artifacts:` indique où le rapport a été enregistré.

## Analyser le même journal avec Ollama

Lance l’application Ollama et exécute `ollama list` pour voir les modèles installés. L’exemple utilise `mistral-nemo:latest`. Si tu dois le télécharger, exécute `ollama pull mistral-nemo:latest`. Tu peux aussi remplacer son nom dans la commande par celui d’un modèle local qui prend en charge les appels d’outils. [Commandes Ollama](https://docs.ollama.com/cli)

```powershell
python -m cyber_harness "Utilise analyze_auth_log sur auth.log. Compte les échecs et les réussites, indique leurs adresses sources et cite les preuves. Réponds en trois phrases." `
  --scope .\examples\artifacts `
  --model mistral-nemo:latest `
  --tools analyze_auth_log `
  --model-timeout 300 `
  --max-seconds 600 `
  --num-predict 384
```

`--scope` désigne le dossier que les outils peuvent lire. Le chemin `auth.log` est relatif à ce dossier. Avec `--tools analyze_auth_log`, le modèle dispose uniquement de l’outil qui compte et regroupe les événements de connexion au format `clé=valeur`.

**Comment vérifier la réponse ?** Les lignes 1 à 3 contiennent trois échecs pour le compte `demo` depuis `192.0.2.10`. La ligne 4 contient une réussite pour ce même compte depuis `192.0.2.20`. Le journal laisse ouverte la question de l’identité de la personne qui s’est connectée.

## Consulter VirusTotal avec une empreinte SHA-256

L’outil facultatif `virustotal_lookup` consulte le dernier rapport connu de VirusTotal pour une empreinte SHA-256 de 64 caractères hexadécimaux. Le fichier reste sur ta machine. VirusTotal reçoit son empreinte et authentifie la requête avec ta clé API. [Référence de l’API VirusTotal](https://docs.virustotal.com/reference/file-info)

Pour activer cette consultation, crée un fichier `virustotal-policy.json` à la racine du dépôt avec ce contenu.

```json
{
  "targets": [],
  "services": { "virustotal": true }
}
```

Dans PowerShell, saisis ta clé à l’invite masquée. La variable d’environnement sera disponible pour les programmes lancés depuis cette session. Vérifie que le diagnostic affiche `virustotal_enabled` et `virustotal_key_configured` à `true`.

```powershell
$cle = Read-Host 'Clé API VirusTotal' -AsSecureString
$env:VIRUSTOTAL_API_KEY = [System.Net.NetworkCredential]::new('', $cle).Password
python -m cyber_harness --doctor --network-policy .\virustotal-policy.json
```

Avec Ollama déjà lancé, essaie l’empreinte d’un fichier vide. Pour consulter l’empreinte d’un de tes fichiers, calcule-la d’abord sur ta machine avec `Get-FileHash -Algorithm SHA256`.

```powershell
$empreinte = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
python -m cyber_harness "Utilise virustotal_lookup pour le SHA-256 $empreinte. Résume le résultat et cite la preuve." `
  --scope .\examples\artifacts `
  --network-policy .\virustotal-policy.json `
  --model mistral-nemo:latest `
  --tools virustotal_lookup
```

Dans le résultat de l’outil, `found: false` signifie que VirusTotal ne connaît pas cette empreinte. Si un rapport existe, `last_analysis_stats` donne les nombres de moteurs par catégorie, par exemple `malicious` et `undetected`, lorsque ces statistiques sont disponibles. Chaque moteur peut se tromper. Interprète ces chiffres avec la date de l’analyse et les observations locales.

## Présenter le projet en entretien

> J’ai développé en Python un assistant d’investigation pour la cybersécurité et le bug bounty. Mon objectif était de pouvoir partir d’une question sur une application et d’arriver à un rapport dont je peux vérifier les conclusions. Le modèle tourne en local avec Ollama. Ma contribution, c’est le programme autour du modèle, le *harness*. Il contrôle les outils disponibles, les fichiers accessibles et les cibles réseau autorisées.
>
> Par exemple, à partir de deux échanges HTTP enregistrés dans Burp Suite, je peux comparer les réponses et documenter précisément ce qui change. Si la question concerne le code, je peux utiliser Semgrep. Et si je dispose de l’empreinte SHA-256 d’un fichier, je peux consulter les résultats antivirus déjà disponibles dans VirusTotal. Le fichier reste sur ma machine.
>
> Chaque appel d’outil laisse une trace dans SQLite. Quand le modèle prépare un rapport, je peux revenir à la capture, à la ligne de code ou au résultat qui soutient une observation. C’est moi qui vérifie l’impact avant de soumettre un rapport de bug bounty.

## Du journal au rapport

```mermaid
sequenceDiagram
    participant U as Utilisateur
    participant H as Harness Python
    participant M as Modèle local via Ollama
    participant T as Outil de lecture
    U->>H: Question et dossier autorisé
    H->>M: Question et outils disponibles
    M->>H: Demande d’analyse de auth.log
    H->>T: Vérifie le périmètre et lance la lecture
    T-->>H: Événements et numéros de ligne
    H->>M: Résultat enregistré sous E0001
    M-->>H: Rapport avec références
    H-->>U: Statut et chemin du rapport
```

Chaque exécution crée un dossier dans `runs/`. Pour enregistrer les résultats ailleurs, passe `--output` avec un chemin situé en dehors du dossier de lecture.

| Fichier | Ce que tu peux vérifier |
| --- | --- |
| `report.md` | La réponse finale et ses références, par exemple `[E0001]`. |
| `evidence.sqlite3` | Pour chaque référence, l’outil appelé, ses arguments et le résultat enregistré. |
| `run.json` | La question, le périmètre, les outils sélectionnés et le statut final. |

Si tu vois **`needs_review`**, ouvre le rapport et compare les références avec les résultats des outils. Quand une référence manque ou est inconnue, le harness peut demander une correction au modèle s’il reste du temps et un tour disponible. Même avec le statut `completed`, vérifie que la preuve citée soutient la conclusion.

## Attente et arrêt

- `Waiting for Ollama` indique qu’une réponse est en cours. `--model-timeout` limite la durée d’une requête, tandis que `--max-seconds` limite la durée totale de l’analyse.
- Appuie sur **Ctrl+C** dans PowerShell pour interrompre l’analyse. Le harness conserve les résultats d’outils déjà enregistrés.
- Pour libérer la mémoire du modèle, exécute `ollama stop mistral-nemo:latest`. Utilise `ollama ps` pour voir les modèles encore chargés.

## Outils et code

Les outils locaux permettent aussi de rechercher du texte, de comparer deux fichiers et de lire les échanges HTTP d’une capture HAR. Les intégrations facultatives comprennent l’import de captures Burp, la lecture des alertes ZAP et l’analyse de code avec Semgrep dans Docker. La commande `--doctor` affiche la configuration détectée.

Pour utiliser Semgrep sur des fichiers locaux, démarre Docker Desktop et construis l’image depuis la racine du dépôt avec `docker build -t cyber-harness-worker:local ./docker`. Relance ensuite `python -m cyber_harness --doctor` et vérifie que le champ `worker.available` vaut `true`. Les deux exemples sur `auth.log` fonctionnent sans Docker.

| Fichier | Rôle |
| --- | --- |
| [cli.py](cyber_harness/cli.py) | Lit les options PowerShell ou terminal et démarre une exécution. |
| [agent.py](cyber_harness/agent.py) | Coordonne les appels d’outils et vérifie les identifiants de preuve. |
| [providers.py](cyber_harness/providers.py) | Gère la démo et les échanges avec le serveur Ollama local. |
| [tools.py](cyber_harness/tools.py) | Contrôle l’accès aux fichiers et analyse les journaux et captures HAR. |
| [storage.py](cyber_harness/storage.py) | Écrit les rapports et les résultats dans SQLite. |

Depuis la racine du dépôt, tu peux afficher les options ou lancer la suite de tests.

```powershell
python -m cyber_harness --help
python -m cyber_harness --doctor
python -m unittest discover -s tests -v
```
