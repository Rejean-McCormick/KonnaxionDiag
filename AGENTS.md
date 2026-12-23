> **Reprise V6.11.3 :** lire [le complément opérationnel](docs/GO_LIVE_V6113_RESUME.md). La preuve native signée et la reprise du job préparé restent obligatoires.

> **Référence active V6.11 — GO LIVE et profil Développement :** [guide opératoire et consignes IA](docs/GO_LIVE_V611_DEVELOPMENT.md). Lire en premier pour toute reprise de capsule autonome. Standard et Renforcé inchangés ; Développement explicitement non Standard, aucune preuve inventée.

> **V6.10.1 — référence opératoire actuelle :** [guide de reprise unique](docs/GO_LIVE_V6101_ASSURANCE.md). Corriger le contexte réel du service et n’autoriser que la restauration isolée par permis root exact, temporaire et non public. Ne jamais modifier le mode global ni le PEP. Réutiliser le reçu chiffré immuable, les autorités et le job préparé. Les collectes SEC ne sont pas des attestations; aucun faux PASS, aucune branche secondaire.

> **V6.10 — référence historique :** [reprise, récupération réelle et qualification](docs/GO_LIVE_V610_ASSURANCE.md). Réutiliser le job préparé, la capsule et ses reçus ; ne jamais reconstruire ou contourner le PEP pour obtenir un PASS. Sauvegarde chiffrée hors VPS et exercice isolé réels ; signatures SEC uniquement après revue propriétaire documentée. Pas de branche secondaire.

<!-- koa-multilingual-v6-20261129:begin -->
> **Référence de développement multilingue :** [Architecture multilingue du dépôt](docs/MULTILINGUE_ARCHITECTURE.md). Elle décrit le fonctionnement cible achevé et prévaut sur les anciennes orientations linguistiques. Les [adaptations et vérifications du code](docs/CODE_A_METTRE_A_JOUR_MULTILINGUE.md) sont suivies séparément. Les états de version, preuves historiques, verrous et contrats d’exécution propriétaires restent inchangés.
<!-- koa-multilingual-v6-20261129:end -->

> **V6.7 — référence historique :** [guide V6.7](docs/GO_LIVE_V67_ASSURANCE.md). Les jalons, rapports et procédures précédents restent historiques; ne pas les prendre pour une admission de production.

> **V6.8 — référence historique :** [guide V6.8](docs/GO_LIVE_V68_ASSURANCE.md). Le standard et le renforcé partagent le PEP strict. Pas de preuves synthétiques, ni de migration/restore de production non admis.

> **V6.8.1 — référence historique du pare-feu :** [pare-feu et reprise GO LIVE](docs/GO_LIVE_V681_FIREWALL_ASSURANCE.md). Employer le backend mesuré réel, ne jamais simuler une preuve. Maintenir les contrôles PEP et éviter les opérations manuelles redondantes.

> **V6.9 — référence historique du scope :** [GO LIVE autonome et qualification versionnée](docs/GO_LIVE_V69_ASSURANCE.md). Reprendre les jobs existants, standard Compose ou renforcé selon la politique propriétaire; audits différés explicitement non qualifiés. Aucune preuve inventée, aucun contournement du PEP, aucune branche secondaire.

# Consignes agents — KonnaxionDiag

<!-- kx-offline-v6:begin -->
## Qualification offline V6

Lire [le contrat ReleaseSet](docs/CAPSULE_OFFLINE_RELEASESET_V6.md) avant de modifier S09, le Release Gate ou la liaison au PEP. Ne pas imiter une preuve manquante ou réutiliser les preuves de l'ancienne production pour une candidate.
<!-- kx-offline-v6:end -->


> Proposition rédigée à partir du SmartDump du 20 novembre 2026. Ce fichier ne remplace pas une décision, un contrat ni une politique du propriétaire. En cas de consigne plus récente, **la consigne propriétaire prévaut**.

- Commencer par [`docs/ai/INDEX.md`](docs/ai/INDEX.md), puis [`docs/ai/AI_CONTEXT.md`](docs/ai/AI_CONTEXT.md).
- Domaine : Diagnostic indépendant Konnaxion : vérifications fonctionnelles N00–N11, de sécurité S00–S14 et preuves de ReleaseSet.
- Autorité : Le moteur produit des rapports et attestations; l’enforcement réel appartient aux PEP (Capsule Manager, agent ou contrôleur d’admission).
- Précaution principale : Qualification n’est ni déploiement ni autorisation d’exécuter; un résultat signé sans vérification au PEP ne suffit pas.
- Avant de modifier, relire les sources propriétaire listées dans l'index, les éventuels locks et les tests du dépôt actif.
- Ne lancer ni effet distant, ni déploiement, ni publication, ni migration, ni promotion de preuves sans approbation explicite.
- Les rapports RepoSurveyor sont des **profils d'ingénierie**, pas des certificats de maturité. Ne pas les inventer.
- Le Framework Kristal v11 reste facultatif et non bloquant, sauf contrat adopté explicitement par ce propriétaire.


**Politique Git du propriétaire :** travailler directement sur main, sans créer de branche secondaire d’initiative IA. Vérifier état propre, origine et provenance avant les changements. Ne pas réécrire les commits historiques utilisés dans les reçus de release.

> **V6.11.1 — diagnostic et qualification offline :** lire [guide de reprise](docs/GO_LIVE_V6111_DIAGNOSTIC.md). Préparer l'environnement épinglé avant release-all, préserver les sorties générées à chaque niveau et lire les métadonnées des sauvegardes sous le contexte d'audit prévu. Ne pas réexécuter S13 ni assimiler l'ancien runtime à la candidate. Aucun relâchement du PEP.

## Reprise V6.11.4

Lire [GO_LIVE_V6114_LOCAL_QUALIFICATION.md](docs/GO_LIVE_V6114_LOCAL_QUALIFICATION.md) avant de modifier une candidate préparée. Les preuves signées et la politique PEP ne sont pas des paramètres de débogage.

## V6.11.5 — Worlds et qualification native

Lire [le contrat de qualification Worlds](docs/GO_LIVE_V6115_WORLDS.md). Distinguer les tests du moteur autonome de l’intégration métier dans Konnaxion. Ne pas neutraliser une erreur de test ou de nettoyage et ne jamais appliquer de cascade à une base réelle.

## V6.11.6 — Reprise après expiration de la Gate

Lisez [le contrat de continuation signé](docs/GO_LIVE_V6116_CONTINUATION.md). Faire approuver les risques avant de rafraîchir S09; une autorisation expirée n’est jamais réutilisable.

## V6.11.8 — récupération d'un basculement interrompu

Lire [le contrat borné](docs/GO_LIVE_V6118_INTERRUPTED_CUTOVER.md). Ne jamais prolonger une admission expirée. En Développement uniquement, avec accord explicite et provenance validée, conserver la mesure S12 historique de la cible avant interruption et mesurer le réseau maintenant; S12 intégral réel est obligatoire après démarrage. Aucun PASS frais inventé et aucun relâchement du PEP. Distinguer la réussite des tests simulés de celle du job réel.
