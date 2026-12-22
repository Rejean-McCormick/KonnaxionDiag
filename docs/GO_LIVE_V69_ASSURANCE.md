# V6.9 — qualification versionnée du déploiement Compose

Décision propriétaire du 22 décembre 2026 : profil standard avec contrats
externes critiques applicables bloquants; autres audits explicitement non
qualifiés. Mode renforcé : tous les contrats. Le registre SEC-01 à SEC-53 reste
entier, sans suppression, exception tacite ou déclaration automatique de N/A.

## Scope de mise en production

| Groupe | Contrats obligatoires (standard) | Motif |
| --- | --- | --- |
| Natifs | SEC-29, SEC-33, SEC-43 | Images immuables, ReleaseSet mesuré, restauration éprouvée |
| Identité et autorité | SEC-01, SEC-06, SEC-07, SEC-08, SEC-10, SEC-18 | Identité, PEP, habilitations, privilèges, autorisation objet et isolation multi-tenant |
| Cryptographie | SEC-20, SEC-23 | Clés à usages séparés et séparation des domaines |
| Chaîne et changements | SEC-26, SEC-27, SEC-32 | Source, provenance et changements de sécurité |
| Transitions et agence | SEC-42, SEC-47, SEC-51 | Échec fermé, capacités d'outils, approbation humaine |

Les 36 autres contrats sont des audits non qualifiés lorsqu'aucune preuve n'est
fournie. Les risques associés restent à traiter, y compris les contrôles
transversaux et ceux spécifiques à Kubernetes. L'absence du runtime Kubernetes
n'est pas, à elle seule, une attestation de non-applicabilité. Une preuve d'audit
optionnelle fournie mais invalide, expirée ou négative reste bloquante.
Aucun identifiant arbitraire dans la configuration ne peut réduire le scope.

## Politiques signées

- `konnaxion-security-policy-v69-standard-compose` : 17 obligatoires,
  36 audits suivis.
- `konnaxion-security-policy-v69-reinforced` : 53 obligatoires, aucun différé,
  campagne release-all signée fraîche (15 min au PEP renforcé).
- Le scope figure dans le finding réel S14 puis dans le verdict signé:
  required_ids, audit_ids, verified_ids, failed_ids,
  deferred_not_qualified_ids; sujet ReleaseSet et registre liés. Le PEP
  reconstruit la liste attendue depuis le code de politique et refuse tout
  défaut de couverture, changement de mode, registry digest ou sujet,
  verdict incomplet et campagne autre que release-all.
- Les attestations exactes, signées, approuvées et non expirées peuvent être
  réutilisées pour le **même** ReleaseSet. Pas de réemploi de scope équivalent
  V6.8 entre ReleaseSets avec V6.9. Les limites existantes restent 24 h SEC,
  30 jours S13, Gate 15 min, plus les dates d'expiration propres aux preuves.
- La configuration globale `required_contracts: "all"` demeure intacte;
  V6.9 est sélectionné explicitement par la politique de cette cible et la
  configuration isolée du pack. Les anciennes campagnes ne changent pas.
- Une campagne standard PASS signifie « scope de mise en production satisfait »,
  pas « 53 contrats qualifiés ». L'état des audits est visible dans le verdict.

## S13 — un exercice réel, pas une nouvelle formalité à chaque lancement

Dans `qualification-required.json` figurent le sujet mesuré et le reçu de
sauvegarde du job. Dans `recovery-discovery.json` figurent les fichiers et
emplacements détectés; ce fichier n'est pas une preuve. Pour la première
qualification, l'opérateur doit disposer d'un environnement de restauration
isolé autorisé et d'une copie hors serveur vérifiée. L'exercice restaure les
données, démarre l'application isolée et vérifie des données critiques.
L'autorité de récupération approuvée signe l'attestation universelle
`recovery.restore-drill` sur le ReleaseSet exact, avec identité de sauvegarde,
cible isolée, environnement, epochs de confiance/révocation, ancrage d'audit,
horodatages et résultats authentiques. Le fichier et sa signature vont dans
les chemins configurés par S13. Paramétrer les clés publiques des autorités
dans `kdiag.config.local.json` ou KX_V67_DIAG_CONFIG. Ne jamais substituer la
clé de capsule, ni inventer des résultats ou des signatures. Une preuve
absente arrête le déploiement mais ne reconstruit pas la candidate.

Les preuves SEC externes critiques utilisent le même format universel, avec
`evidence_type=security.contract.SEC-xx`, statement.contract_id correspondant,
sujet exact, digest de politique et de preuve, fraîcheur, signature de
l'autorité par contrat/groupe. Les autorités doivent être effectivement
approuvées; configurer leurs clés publiques et, si applicable, leurs issuers.
Aucun fallback global ni format legacy.

## IA : reprise sûre et efficace

Source de vérité = main et reçus de la candidate actuelle. Les tests sont des
fixtures, jamais des preuves de production. Ne pas confondre découvertes,
mesures techniques, verdict signé et admission/activation. Ne pas ajouter de
nouvelle technologie d'architecture pour résoudre un problème de métadonnées.
Réutiliser le Manager et le PEP natifs. Ne pas copier de données hors VPS sans
autorisation; en cas de preuve manquante, signaler seulement l'entrée réellement
nécessaire et conserver la préparation.
