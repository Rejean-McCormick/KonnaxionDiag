# V6.11.3 — reprise de la candidate déjà préparée

Complément aux guides V6.11 et V6.11.1. Ne pas réinstaller la capsule,
réimporter des images, recréer les autorités, refaire S13 ou actualiser
l'Agent uniquement parce que le moteur de diagnostic local a changé.

- Les recettes de construction Docker ne sont pas l'identité déployée.
  Dans le profil Développement offline, S03 vérifie la preuve native signée
  fraîche de l'Agent, liée à la candidate et au ReleaseSet mesuré exact.
  Le contrôle des recettes statiques reste un audit non qualifié lorsque
  leurs tags sont mutables. Standard/Renforcé ne sont pas assouplis.
- S08 accepte une configuration explicite tag/digest et conteneur/projet/
  digest pour ce VPS partagé. Les images sans tag précédemment observées
  sont conservées, non autorisées à démarrer. Tout nouveau tag/digest ou
  service inattendu bloque. Aucun prune; tous les contrôles d'isolement,
  de ports, montages, privilèges et IOC existants restent actifs.
- Ne pas utiliser la base de production pour les diagnostics fonctionnels.
  Le lanceur garde un PostgreSQL/Redis jetables sur loopback pendant toute
  la campagne; réutilise le venv, les modules et Worlds épinglés; exécute
  les CLI Node directement. Le hook optionnel du runner rafraîchit le Gate
  natif au moment des contrôles S03/S09. Le runner standard sans callback
  est inchangé.
- S05 relève de la maintenance hôte; une installation ciblée de Fail2Ban
  et unattended-upgrades est autorisée uniquement après confirmation et
  simulation sans suppression/mise à niveau. Aucune modification SSH
  automatique. Les autres hôtes/projets ne doivent pas être redéployés.
- Les WARN ne sont jamais transformés en PASS par le lanceur. Une décision
  propriétaire explicite, portant sur les avertissements mesurés connus,
  peut créer des dispositions signées limitées à ce sujet, à leur empreinte
  et à une échéance courte. Aucune disposition pour les FAIL, pour un
  avertissement inconnu ou pour les niveaux fonctionnels N.
- Ne pas modifier l'ancienne preuve d'intégration V6.11 : les empreintes
  Agent restent celles de cette publication. Le reçu integration-v6113.json
  identifie les correctifs uniquement locaux. Les preuves et le verdict
  sont produits par le runner réel; la décision d'activation reste au PEP
  natif, puis au job Manager de reprise existant.
