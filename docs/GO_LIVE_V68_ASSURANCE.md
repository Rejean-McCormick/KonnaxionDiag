# Assurance V6.8 — preuve périodique, delta et admission exacte

État initial : S13, SEC et leurs autorités manquent dans le journal V6.7.
Le provisionnement Diag et Gate autorisé ne rend pas ces preuves valides.
La campagne, le ReleaseSet complet, la signature, l'identité Agent et le PEP
restent obligatoires. Une vérification de backup n'est pas un test de restore.

## Politique et invalidation

La politique d'autorisation `konnaxion-security-policy-v68` signe un objet
`qualification_lifecycle` contenant mode et liste des réutilisations, le cas
échéant. Le PEP exige cet objet et ne peut pas accepter une autorisation qui
dépasse la date limite d'une preuve réutilisée. Le mode renforcé exige
`mode=reinforced`, aucune réutilisation, et conserve le contrôle V6.7 de 15 min.

Standard : le vérificateur accepte d'abord une preuve exacte signée valide,
comme auparavant. Aucun changement des exigences SEC, des clés autorisées ni
de S13. Les preuves exactes encore fraîches peuvent être conservées et les
campagnes restent réelles. Une attestation de delta exacte peut être émise
par une autorité compétente après évaluation réelle du changement : ce n'est
pas un nouveau mécanisme de signature de preuve depuis un ancien résultat.

L'équivalence automatique est **opt-in**, désactivée par défaut. Ce mécanisme
conservateur ne s'étend pas à une version qui modifie des octets de code ou
d'infrastructure. Une portée plus fine exigerait une spécification séparée
des dépendances de chaque contrôle, des mesures indépendantes et des tests.
La modification du seul commit Git, avec tous les autres champs de l'identité
et politiques rigoureusement identiques, peut être couverte. Une preuve
signée doit contenir `subject.compatibility_scope` (schéma
`konnaxiondiag.equivalent-evidence-scope.v1` et digest), et elle doit avoir
une expiration explicite. Le digest inclut identité complète sauf le commit,
qualification_policy_digest, registre SEC, policy_digest attendu, type de
preuve, identité de cible et capsule mesurées, environnement, epoch de confiance et epoch de révocation.

Pour l'activer, configurer explicitement dans la configuration locale :
```json
{
  "qualification_lifecycle": {
    "enabled": true,
    "mode": "standard",
    "environment_id": "IDENTITE-REELLE-APPROUVEE",
    "trust_epoch": "EPOCH-REELLE-APPROUVEE",
    "revocation_epoch": "EPOCH-REELLE-APPROUVEE",
    "reusable_evidence_types": ["recovery.restore-drill"]
  }
}
```
L'exemple ci-dessus est une structure, pas une configuration valable ni une
preuve. L'autorité doit inspecter les mesures et appeler
`assurance.lifecycle.equivalent_scope(release_set, cfg, evidence_type,
expected_policy_digest)` pour produire la portée de son attestation. Les
clés de confiance, la liste d'issuers attendus et le digest de policy attendu
doivent être configurés explicitement. L'empreinte de portée doit provenir du
ReleaseSet réel de la preuve originale. Changer un champ associé invalide la
portée; changer le mode en renforcé désactive la réutilisation. L'échéance
est le minimum de l'expiration signée et de l'âge maximum existant. La durée
d'autorisation ne peut pas dépasser cette échéance. Pas de prolongation
automatique. Le code ne signe, ne modifie et ne promeut aucune attestation
externe. Le premier vrai audit reste indispensable.

## Recherche et preuve de restauration

S13 vérifie notamment la présence d'un backup récent sur le chemin configuré.
Le reçu de la préparation fournit le chemin natif du backup nouvellement
vérifié, à utiliser dans une campagne si aucun chemin n'est configuré.
Le journal de découverte de V6.8 et sa demande de qualification sont des
inventaires, pas des preuves. Le vérificateur universel requiert un restore
isolé réel, base restaurée, application démarrée, données critiques vérifiées,
copie hors serveur vérifiée, opérateur, timestamps et sujet (backup_digest,
identité de cible, environnement, epochs et ancre d'audit).
L'autorité S13 et les autorités SEC sont distinctes du simple signataire de
verdict : ne pas les déduire ou générer de confiance implicite. Les contrôles
SEC natifs restent SEC-29, SEC-33 et SEC-43; les autres requièrent la preuve
signée externe conforme. Le pack détecte les manquants en une fois.

Consulter AGENTS.md, le contrat ReleaseSet, le guide Manager V6.8 et V6.7
historique. Aucun test unitaire ni rapport de laboratoire n'est une
autorisation de production. Les sources de code et docs avancent sur main
sans réécriture d'historique.
