# V6.11.1 — diagnostic offline : préconditions et intégrité

Ce correctif ne change **aucune** politique d'admission. Le profil Développement
V6.11 exige encore les contrôles techniques natifs et un verdict signé. Ne pas
assimiler un succès de tests d'outils à une autorisation de production.

## État vérifié par les reçus opérateur du 22 décembre 2026

- Candidate `konnaxion-v14-release-2026.12.20-offline-1825166f`, archive
  `db0e9f6e8c9f3546ea2e5d44af16db8c54b88efb374ea2ce9e24ae006a9cca67`.
- ReleaseSet `sha256:fe09556893fd1c23e5672fdbfb1a3957e6cd5d44140bceb066e9d060db2f381c`.
- Préparation native `86033058-83be-4343-86b5-99feca8b39f8`.
- App: 860e0d1e50d0b9d233177dfb8fbdbae5b69a6d58, Worlds CI:
  6c171ede2d70fa889217be9b12fa75ffd32e8a74 (vérifier aussi le digest WORLD_ENGINE.lock.json).
- Agent actualisé, S09 preuve signée, S13 restauration réelle signée et
  copie chiffrée déjà vérifiée. Ne pas répéter ces travaux si sujet,
  fraîcheur et intégrité restent satisfaits.
- Diag release-all V6.11 bloqué. Pas de mise en ligne.

## Correction

N04 et N10 invoquent des scanners qui écrivent les quatre inventaires suivis
par Git (routes backend et endpoints frontend au format JSON/CSV). Le runner
archive les sorties modifiées sous `levels/N04/generated` ou
`levels/N10/generated` et restitue les fichiers originaux avant de poursuivre.
La provenance reste celle de la source Git; les autres mutations ne sont pas
autorisées. Ne pas masquer les modifications via skip-worktree, assume-unchanged
ou une liste d'exclusions de la propreté Git. Ne pas éditer le checkout ciblé
simultanément avec la campagne.

S13 lit les métadonnées par SSH privilégié selon la configuration existante
de sudo non interactif, sans toucher aux propriétaires, ACL ou données.
Un find en échec, résultat absent/dupliqué, chemin absent/vide, horodatage
invalide, sauvegarde trop ancienne ou située hors du périmètre ne vaut
jamais PASS. La vérification indépendante du reçu de restauration signé
n'est pas modifiée. Cette mesure de métadonnées n'est pas une preuve
de restauration; les deux restent nécessaires selon le contrat.

## Lanceur correctif et suite

Le pack local corrige uniquement Diag sur main après contrôle du commit
d'origine. Il archive les quatre changements de la copie isolée avant
restauration depuis HEAD (jamais sur le dépôt applicatif de développement).
Il prépare le sibling Worlds au commit exact via archive Git et vérifie
le verrou propriétaire. Avec l'environnement requis disponible, installe
les dépendances de qualification de la CI dans un venv isolé Python 3.12
et les modules frontend à partir du lockfile pnpm. Ce n'est pas un rebuild
de capsule. Aucun déploiement, refresh Agent, nouveau backup, changement
VPS ou modification d'un autre projet. Les installations localement peuvent
prendre quelques minutes. Le rapport de reprise ne modifie ni la preuve
S13, ni state-v611.json. Les preuves V6.11 ne sont pas un nouveau verdict.

Avant une nouvelle campagne complète préparer un PostgreSQL/Redis local
isolé et dédié avec ports loopback et secrets éphémères, s'assurer qu'aucune
variable DATABASE_URL ou env de production n'est utilisée. Les tests
N02/N06/N07 demandent des fixtures et ne doivent jamais être exécutés
contre une DB active. Mesurer le runtime local isolé en N05 ou le déclarer
non disponible, sans prétendre qu'il a été testé. N09 et S12 doivent
distinguer la production actuellement active de la candidate et être
configurés vers la cible explicite. Ne pas utiliser le HEAD Worlds courant.

## Bloqueurs encore indépendants du correctif

- S03 compare des recettes Docker statiques avec l'immuabilité de l'objet
  déployable. À terme, distinguer reproductibilité de *construction* et
  image effective vérifiée depuis le Gate signé et l'inventaire offline.
  Tant que le contrat n'est pas aligné, ne pas déclarer les tags épinglés.
- S05: Fail2Ban et unattended-upgrades absents sur le VPS partagé.
  La maintenance de l'hôte doit être explicitement autorisée; ne pas faire
  une mise à niveau globale dans un installateur applicatif.
- S06: transfert SSH employé potentiellement par Wormhole; pas de changement
  automatique de sshd ni de suppression d'accès.
- S08: Ékole et UCKK cohabitent. Préparer un inventaire explicite, approuvé,
  d'images et services légitimes. Garder les contrôles de ports/montages/
  privilèges et IOC de l'hôte. Ne pas autoriser indistinctement tous les
  conteneurs ni lancer un prune.
- S10/S11: établir l'allowlist de clés SSH et sudo selon identité réelle
  et autorisation du propriétaire. S12: vérifier TLS externe sans bypass.
- S01: distinguer une autorisation réseau ciblée des permissions génériques;
  traiter les avertissements selon les dispositions signées existantes.

Les vérifications natives ci-dessus restent inchangées dans V6.11.1.
Ne pas relancer un ancien pack épinglé sur un commit antérieur. Lors de
l'intégration suivante, prolonger la procédure de reprise existante avec le
nouveau commit Diag et les reçus réels; vérifier les modules de l'Agent
uniquement si pertinents. Aucun POST d'activation si le PEP ne confirme
pas PASS. Après activation confirmer identité exécutée et HTTPS.
