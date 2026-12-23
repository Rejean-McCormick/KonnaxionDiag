# V6.11.8 — reprise bornée d'un basculement interrompu

## Cas réel et limites

V6.11.7 a corrigé la compatibilité de Docker Compose 2.26.1 (option
`run --pull` absente). Les tests Manager sont réussis et l'Agent correspondant
est installé. Cela **n'est pas** le GO LIVE. Le démarrage précédent s'est arrêté
après l'arrêt des services, PostgreSQL seul a redémarré. La capsule officielle,
l'inventaire d'images préparé et les preuves S13 n'ont pas à être reconstruits.

Le renouvellement d'une autorisation expirée est une **nouvelle admission**;
ne jamais changer son expiration à la main, rejouer un ancien jeton, modifier
l'horloge, simuler une preuve ni passer outre le PEP. Le mode ci-dessous ne
concerne que **Développement, non Standard** avec accord explicite du
propriétaire, même instance, même candidate, même ReleaseSet et même politique.

## Reprise

1. Vérifier le job de préparation réussi, le job d'activation échoué en
   phase connue, l'absence d'autre job, l'intégration Manager qualifiée,
   le refresh Agent réussi et les deux mesures du module réellement installé.
2. Authentifier le verdict PASS historique avec la clé déjà approuvée et
   vérifier l'identité et tous les digests signés. La vérification PEP à
   l'instant historique sert **seulement à établir la provenance**. Elle
   n'autorise pas une activation aujourd'hui. Comparer les octets originaux
   à l'archive locale et à ce que le VPS a effectivement reçu.
3. Conserver les résultats N00–N11 d'origine sans les modifier. S12
   (TLS/HTTP du domaine avant interruption) est un résultat **historique**,
   pas une observation de l'application nouvellement démarrée. Accepter
   explicitement sa conservation pendant la reprise de développement,
   pendant au plus 24 heures après le début de la campagne originale.
   Revérifier la résolution DNS, l'expiration du certificat historique,
   chaque port interdit pour chaque adresse IPv4 et IPv6, et enregistrer
   les ports publics manquants comme mesures d'indisponibilité.
4. Dériver l'inventaire partiel des huit services précédemment approuvés :
   seul PostgreSQL reste sain dans le projet Konnaxion, tous les autres
   projets restent exactement les mêmes. Ne jamais construire une
   allowlist arbitraire à partir de l'état observé. Exécuter les autres
   niveaux S00–S14 réellement, y compris S08 sur cette attente précise,
   S09 et S13 sur la preuve réelle déjà signée. S09 est remesuré après
   toute revue d'avertissements.
5. Produire une nouvelle autorisation native, signature Ed25519 et nonce
   frais, durée maximum 15 minutes, sans dépasser la durée de validité
   de la campagne historique. La métadonnée signée
   `campaign_continuation` indique le digest du rapport original, les
   niveaux conservés, les mesures externes actuelles et l'obligation de
   refaire S12 après le démarrage.
6. L'Agent mesure indépendamment le ReleaseSet, vérifie le PEP à l'heure
   actuelle, puis installe les trois documents exacts. Soumettre un
   nouveau job de reprise **natif**, utilisant la préparation existante.
   Ne jamais rejouer un POST incertain. Aucun nouveau rebuild, transfert
   de capsule, restauration, changement de permissions ou refresh Agent.
7. Distinguer le démarrage natif (identité active + HTTPS du job) de la
   confirmation finale : exécuter S12 natif intégral après démarrage,
   vérifier DNS inchangé et signer le reçu de post-qualification.
   Si S12 échoue, annoncer que l'application a démarré mais que la
   qualification externe post-démarrage n'est pas confirmée; ne pas
   relancer le GO LIVE automatiquement. Standard et Renforcé inchangés.

## Consignes pour l'IA

Utiliser d'abord les données des jobs persistants, le ReleaseSet signé,
la préparation exacte et les rapports existants. Ne pas recommencer toute
la qualification parce que le dernier job échoue. Les sorties de tests
simulés ne sont jamais des états réels de production. Annoncer le GO LIVE
uniquement avec l'identité du nouveau job réel réussi et le résultat
post-démarrage. Si un prérequis est différent, rapporter le contrôle
précis en échec, préserver les acquis et ne pas faire de mutation
automatique hors de son périmètre. Cette exception de continuité S12 ne
s'applique pas aux nouvelles releases, aux autres instances, aux profils
Standard/Renforcé ou à une preuve modifiée ou trop ancienne.

Ce correctif ne transforme pas une admission Développement en audit
Standard ou Renforcé : les 50 contrats externes non qualifiés restent
explicitement non qualifiés.
