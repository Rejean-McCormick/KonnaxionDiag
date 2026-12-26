> **Consolidation du 24 décembre 2026 (correctifs locaux proposés) :** [contrat et limites](../ARCHIVE_RELEASE_ALL_2026-12-24.md). Les procédures et preuves natives précédentes demeurent applicables.

> **Référence active V6.11 — GO LIVE et profil Développement :** [guide opératoire et consignes IA](../GO_LIVE_V611_DEVELOPMENT.md). Lire en premier pour toute reprise de capsule autonome. Standard et Renforcé inchangés ; Développement explicitement non Standard, aucune preuve inventée.

<!-- koa-multilingual-v6-20261129:begin -->
> **Référence de développement multilingue :** [Architecture multilingue du dépôt](../MULTILINGUE_ARCHITECTURE.md). Elle décrit le fonctionnement cible achevé et prévaut sur les anciennes orientations linguistiques. Les [adaptations et vérifications du code](../CODE_A_METTRE_A_JOUR_MULTILINGUE.md) sont suivies séparément. Les états de version, preuves historiques, verrous et contrats d’exécution propriétaires restent inchangés.
<!-- koa-multilingual-v6-20261129:end -->

> **V6.7 — référence opératoire actuelle :** [guide V6.7](../GO_LIVE_V67_ASSURANCE.md). Les jalons, rapports et procédures précédents restent historiques; ne pas les prendre pour une admission de production.

<!-- kOA Doc Server · Docs IA · lot 03 · projet : KonnaxionDiag · proposition dérivée à valider -->
# Navigation IA — KonnaxionDiag

<!-- kx-offline-v6:begin -->
## Qualification de la capsule autonome V6

Lire [le contrat offline](../CAPSULE_OFFLINE_RELEASESET_V6.md). Vérifier les producteurs réels de preuves et les identités mesurées ; conserver la séparation qualification, autorisation et exécution.
<!-- kx-offline-v6:end -->


**Objet constaté :** Diagnostic indépendant Konnaxion : vérifications fonctionnelles N00–N11, de sécurité S00–S14 et preuves de ReleaseSet.

**Frontière de responsabilité :** Le moteur produit des rapports et attestations; l’enforcement réel appartient aux PEP (Capsule Manager, agent ou contrôleur d’admission).

**Source :** `SmartDump_20261120_221507.zip` → `KonnaxionDiag_Code_snapshot.zip` (20 novembre 2026). Le chemin Windows est une déclaration de snapshot, pas une vérification de l'état actuel.

**Statut :** Documentation de navigation dérivée de sources propriétaires, à revoir. Ce document ne vaut ni profil d'ingénierie mesuré, ni certification, ni permission d'exécution.

## Ordre de lecture — fichiers réellement présents dans la capture

1. [`README.md`](../../README.md) — SHA-256 `c65b975230af7f81…` dans la capture.
2. [`docs/ARCHITECTURE.md`](../../docs/ARCHITECTURE.md) — SHA-256 `4b55696387b90749…` dans la capture.
3. [`docs/BRANCH08_STRICT_RELEASE_VERIFICATION.md`](../../docs/BRANCH08_STRICT_RELEASE_VERIFICATION.md) — SHA-256 `a7b6b38d8f575826…` dans la capture.
4. [`assurance/security_contracts.json`](../../assurance/security_contracts.json) — SHA-256 `00594bd08ddf733e…` dans la capture.
5. [`pyproject.toml`](../../pyproject.toml) — SHA-256 `85d5e1f87eca2070…` dans la capture.

## Parcours recommandé pour une intervention assistée par IA

1. Identifier la question, le sous-système concerné et les responsabilités du propriétaire.
2. Lire les documents ci-dessus **dans cet ordre**; consulter les contrats et consignes propriétaires plus récents si le checkout a évolué.
3. Épingler les commits, images et politiques du ReleaseSet, exécuter les campagnes autorisées, distinguer SEC et niveau S, puis vérifier la signature côté PEP.
4. Établir les vérifications effectivement disponibles dans la révision locale, consigner les résultats et ne conclure qu'à l'intérieur du périmètre couvert.
5. Proposer les changements; demander une décision explicite avant toute écriture à effet, déploiement, publication ou promotion de preuves.

## Risque propre à ce dépôt

Qualification n’est ni déploiement ni autorisation d’exécuter; un résultat signé sans vérification au PEP ne suffit pas.

## Compléments

- [`AI_CONTEXT.md`](AI_CONTEXT.md) : règles de travail et frontières de confiance.
- `AGENTS.md` : s'il existe déjà chez le propriétaire, ses consignes priment sur ces propositions; sinon l'overlay peut en ajouter un sans remplacement.
- `PROFIL_INGENIERIE.md` : optionnel, uniquement après exécution réelle de RepoSurveyor sur un dépôt local et accord explicite pour sa copie.
- Le Framework Kristal v11 est un standard documentaire **facultatif** : lire le profil réellement verrouillé, sans imposer de migration.

## EkoH focused local qualification (2026-12-07)

For EkoH regression start with [`EKOH_QUALIFICATION.md`](../EKOH_QUALIFICATION.md), then the host `scripts/Test-EkoH.ps1`, not the ReleaseSet workflow in the historical inventory above. `ekoh-validation` invokes owner-maintained tests; no Git, delivery fingerprint or release authorization. Latest operator run `20261208T005331Z-035c6f17` passed all four levels. No browser or full release qualification inferred.

## Reprise V6.5.1

Le staging V6.4C du 20 décembre 2026 est observé et conserve la candidate originale. Lire [le contrat de préactivation V6.5.1](../PREACTIVATION_OFFLINE_V65.md). L'intégration du producteur et du vérificateur n'est ni une preuve S09 réelle ni une admission ; poursuivre sur main exclusivement après tests, et ne pas modifier le VPS pendant ce jalon.

> **V6.11.1 — diagnostic et qualification offline :** lire [guide de reprise](../GO_LIVE_V6111_DIAGNOSTIC.md). Préparer l'environnement épinglé avant release-all, préserver les sorties générées à chaque niveau et lire les métadonnées des sauvegardes sous le contexte d'audit prévu. Ne pas réexécuter S13 ni assimiler l'ancien runtime à la candidate. Aucun relâchement du PEP.

- [V6.11.3 — reprise locale et admission native](../GO_LIVE_V6113_RESUME.md) : conserver les acquis et les preuves existantes.

- [V6.11.4 — qualification locale et reprise native](../GO_LIVE_V6114_LOCAL_QUALIFICATION.md) : fixtures test-only, CommonJS, mode Next de production, journaux, archivage et arrêt précoce.

## V6.11.5 — Worlds et qualification native

Lire [le contrat de qualification Worlds](../GO_LIVE_V6115_WORLDS.md). Distinguer les tests du moteur autonome de l’intégration métier dans Konnaxion. Ne pas neutraliser une erreur de test ou de nettoyage et ne jamais appliquer de cascade à une base réelle.

## V6.11.6 — Reprise après expiration de la Gate

Lisez [le contrat de continuation signé](../GO_LIVE_V6116_CONTINUATION.md). Faire approuver les risques avant de rafraîchir S09; une autorisation expirée n’est jamais réutilisable.

- [V6.11.8 — récupération de basculement interrompu](../GO_LIVE_V6118_INTERRUPTED_CUTOVER.md) : renouveler l'admission à partir des preuves historiques authentifiées, mesurer les niveaux actuels et confirmer S12 après le démarrage. Exception bornée au profil Développement, pas de replay.
