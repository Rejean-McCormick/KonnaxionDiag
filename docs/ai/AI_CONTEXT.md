<!-- koa-multilingual-v6-20261129:begin -->
> **Référence de développement multilingue :** [Architecture multilingue du dépôt](../MULTILINGUE_ARCHITECTURE.md). Elle décrit le fonctionnement cible achevé et prévaut sur les anciennes orientations linguistiques. Les [adaptations et vérifications du code](../CODE_A_METTRE_A_JOUR_MULTILINGUE.md) sont suivies séparément. Les états de version, preuves historiques, verrous et contrats d’exécution propriétaires restent inchangés.
<!-- koa-multilingual-v6-20261129:end -->

<!-- kOA Doc Server · Docs IA · lot 03 · projet : KonnaxionDiag · proposition dérivée à valider -->
# Contexte IA — KonnaxionDiag

<!-- kx-offline-v6:begin -->
## Qualification de la capsule autonome V6

Lire [le contrat offline](../CAPSULE_OFFLINE_RELEASESET_V6.md). Vérifier les producteurs réels de preuves et les identités mesurées ; conserver la séparation qualification, autorisation et exécution.
<!-- kx-offline-v6:end -->


## Identité et périmètre observés

Diagnostic indépendant Konnaxion : vérifications fonctionnelles N00–N11, de sécurité S00–S14 et preuves de ReleaseSet.

**Limite d'autorité :** Le moteur produit des rapports et attestations; l’enforcement réel appartient aux PEP (Capsule Manager, agent ou contrôleur d’admission).

**Provenance :** `SmartDump_20261120_221507.zip` → `KonnaxionDiag_Code_snapshot.zip` (20 novembre 2026). Les sources citées sont celles de cette capture; le propriétaire du dépôt conserve l'autorité sur les révisions présentes et futures.

## Avant toute proposition de modification

1. Déterminer si le travail demandé porte sur **un document, un contrat, une donnée, un exécutable ou un résultat dérivé**.
2. Consulter les fichiers propriétaires, dans cet ordre :
   - [`README.md`](../../README.md)
   - [`docs/ARCHITECTURE.md`](../../docs/ARCHITECTURE.md)
   - [`docs/BRANCH08_STRICT_RELEASE_VERIFICATION.md`](../../docs/BRANCH08_STRICT_RELEASE_VERIFICATION.md)
   - [`assurance/security_contracts.json`](../../assurance/security_contracts.json)
   - [`pyproject.toml`](../../pyproject.toml)

3. Vérifier les éventuels `AGENTS.md`, manifests, locks, schémas ou décisions de ce checkout; ne pas traiter cette fiche dérivée comme un substitut.
4. Cartographier producteur, consommateur, format, version et permissions pour chaque frontière franchie.

## Procédure adaptée

**Tâche type :** Épingler les commits, images et politiques du ReleaseSet, exécuter les campagnes autorisées, distinguer SEC et niveau S, puis vérifier la signature côté PEP.

**Éviter précisément :** Qualification n’est ni déploiement ni autorisation d’exécuter; un résultat signé sans vérification au PEP ne suffit pas.

**Contrôles attendus avant la conclusion :** identifier les tests, validateurs et rapports réellement présents sur le système cible; exécuter uniquement ceux qui sont non destructifs et appropriés; relier chaque résultat à une révision et un environnement précis. En absence de code/test (ou si les sources sont insuffisantes), écrire « non vérifié », jamais « PASS ».

## Utilisation par kOA Doc Server

- **Lecture et export :** n'inclure que les documents explicitement sélectionnés, avec chemins relatifs, empreintes et provenance.
- **RepoSurveyor :** profils mesurés séparément à partir du code local. Ne pas fabriquer `ENGINEERING_PROFILE.md` depuis cette fiche; l'alias français est `PROFIL_INGENIERIE.md` après génération réelle.
- **Diagnostics :** observations datées, preuves historiques et états certifiés restent distincts. Aucune promotion automatique.
- **Wikis et vues :** documents dérivés, jamais propriétaires des contrats ni des permissions.
- **Confidentialité :** filtrer secrets, données personnelles, médias sous droits, caches, backups et rapports privés avant un ZIP de contexte IA.
- **Standard Kristal Framework v11 :** si pertinent, consulter le cadre comme référence possible, sans l'exiger pour naviguer ni forcer une migration du profil historique du dépôt.

## État de cette fiche

`DOCUMENTATION_REDACTIONNELLE_A_REVOIR` : elle facilite le démarrage d'un agent, mais **ne prouve aucun état d'intégration, publication, conformité ni maturité**.
