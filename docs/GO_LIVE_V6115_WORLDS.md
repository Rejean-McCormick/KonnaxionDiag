# V6.11.5 — Qualification Worlds native

Diagnostic du 23 décembre 2026 : N02 a exécuté 45 tests Worlds, dont 44 PASS.
Le test Alpha/Beta échoue en mode autonome (migrations métier absentes).
Le même test en configuration hôte `config.settings.test` a exécuté ses
assertions avec succès; pytest a néanmoins retourné 1 à cause du nettoyage
Django: `confidentiality_setting` référence `users_user`, empêchant TRUNCATE.

## Contrat
- N02 conserve les 44 tests du moteur autonome et exécute séparément le
  test Alpha/Beta, avec les migrations et adaptateurs de la source hôte épinglée.
  N10 applique identiquement ce partage à sa sélection native plus courte.
- Utiliser les fixtures demo-alpha/beta épinglées, uniquement durant ces tests.
- Chaque enfant utilise sa propre base de test PostgreSQL, sur le conteneur
  local jetable du lanceur. Le nettoyage Django peut employer CASCADE pour
  l'intégration Alpha/Beta seulement, après contrôle de l'alias, du nom unique,
  du port local attendu et de current_database(). Ce n'est ni un changement
  de migration, ni une exception aux assertions métier, ni un contrôle ignoré.
- Aucun nettoyage par cascade sur un VPS ou une base de développement partagée.
  Toute erreur de test ou de nettoyage d'intégration reste bloquante.
- Les deux sous-commandes doivent réussir; ne pas convertir un teardown
  ERROR en PASS à partir d'un extrait de log.
- N02 doit passer avant le build N03. Les résultats natifs sont archivés dans
  le dossier de travail; S14 exige un rapport complet courant, pas un collage.
- Ne pas reconstruire la capsule préparée ni répéter S13. Préserver les
  reçus, les preuves signées, et la branche main. Ne pas réappliquer le stash
  du comparateur avant la fin de l'opération épinglée.
- PEP strict; profil Développement n'est pas une qualification Standard.

## IA
Lors d'une anomalie, distinguer setup, assertions, teardown et admission.
Reproduire uniquement le sous-test fautif dans un lab jetable avant de modifier
l'application. Une fois le GO LIVE confirmé, consolider le workflow natif dans
Capsule Manager et ces guides; ne pas garder le pack de reprise comme second
moteur de déploiement.
