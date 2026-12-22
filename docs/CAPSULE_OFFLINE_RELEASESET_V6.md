> **V6.7 — référence opératoire actuelle :** [guide V6.7](GO_LIVE_V67_ASSURANCE.md). Les jalons, rapports et procédures précédents restent historiques; ne pas les prendre pour une admission de production.


# KonnaxionDiag 4.2.5 — qualification d'une capsule autonome V6

## Portée

Le Capsule Manager porte le contrat offline V6 et l'Agent demeure le PEP. KonnaxionDiag qualifie la release, sans construire, charger ou activer Docker. La décision V6 conserve les images dans la capsule. Aucune dépendance de registre ne doit être imposée au runtime.

Le snapshot du 20 décembre 2026 confirme la version 4.2.5 et le contrat ReleaseSet existant. La candidate locale du 20 décembre a été signée et ses huit archives vérifiées ; aucune qualification de cette release sur VPS n'est encore observée.

## Huit composants et mesure

Source Git propre, capsule, images, runtime_pack, policy_bundle, infra_manifest, sbom, provenance restent obligatoires. Les chemins de composant sont relatifs au target root et les octets sont digérés ; maintenir la concordance avec les chemins mesurés par l'Agent.

Le mode Agent offline choisit explicitement le type d'identité Docker observé sur le VPS : identifiant du manifeste ou digest de configuration selon la qualification, jamais un tag mutable ni un hash d'archive utilisé à sa place. Utiliser le manifeste de la capsule candidate et l'inventaire signé correspondant. Ne pas reconstruire une identité depuis les images de l'ancienne production.

## Contrats constatés dans le snapshot

- `assurance/release_set.py` : `_capsule_subjects` collecte les sujets de `capsule.security_gate.evidence` dans les résultats S09 ; `build_release_set` exige les composants configurés et une source Git propre. Il ne lit pas automatiquement `release-candidate.json`.
- `profiles/security/levels/s09_runtime.py` et `profiles/security/support/capsule_manager.py` : S09 collecte à distance le Security Gate et sa signature, vérifie confiance, fraîcheur, instance et champs de sujet. Ce n'est pas un producteur autonome de preuves de la candidate.
- `kdiag.config.json` : les listes `release_set.components` et les clés de confiance de sécurité sont vides dans le snapshot ; elles sont à provisionner dans une configuration approuvée. Ne pas écrire de clés privées dans Git.
- `diagcore/release_gate.py` et `assurance/pep.py` : décision signée indépendante, vérification envers l'identité mesurée, politique, fraîcheur et état de qualification. La vérification stricte requiert PASS.

## Travail à réaliser avant le GO LIVE

1. Choisir et vérifier une stratégie de staging qui permet au producteur de mesurer une source Git propre et les fichiers de composants sans changer le commit produit ; les chemins doivent rester mesurables de manière équivalente sur VPS. Ne pas assouplir l'obligation d'arbre propre.
2. Scanner les archives exactes et consigner leurs digests, leur SBOM, la provenance réelle et l'infrastructure. Vérifier la compatibilité Docker du VPS en lecture seule.
3. Concevoir et tester le chemin de preuve pré-activation de la candidate ; l'Agent public ne peut pas être démarré pour produire artificiellement une preuve qui autoriserait ensuite son démarrage. Ne pas réutiliser le Gate de l'ancienne release active, ni injecter une finding S09 fictive. Respecter le Gate et son attestation indépendante, avec les vrais artefacts et clés approuvées.
4. Configurer les composants du ReleaseSet et ses producteurs fiables, puis les campagnes requises (fonctionnel, sécurité, SEC et S14). La CLI `build-release-set` calcule l'identité ; `complete=true` ne prouve pas une qualification. Le registre de preuves et les autorités de signature doivent être réels.
5. Obtenir un verdict signé, frais et acceptable, puis transmettre au PEP uniquement les artefacts publics d'admission. Le PEP doit effectuer sa propre mesure ; ne jamais fournir le digest du verdict comme s'il était une mesure.

Les blocages sont à conserver et à documenter. Voir [Security Assurance](SECURITY_ASSURANCE_V4_2.md), [PEP](KX_AGENT_PEP_INTEGRATION.md), [Branch 08](BRANCH08_STRICT_RELEASE_VERIFICATION.md).

## Etat documentaire

Ce complément décrit le périmètre à intégrer et les points d'entrée vérifiés dans le snapshot. Il ne modifie ni code, ni configuration, ni règle de sécurité, et n'accorde aucune autorisation de déploiement.

## Politique de révision

La branche propriétaire est main. Les mises à jour documentaires n’altèrent pas la révision KonnaxionDiag enregistrée dans le reçu de construction ; la révision utilisée pour les futures campagnes indépendantes doit être identifiée séparément. Ce pack ne remplit pas encore les chemins de composants ou les clés de confiance et ne modifie aucun vérificateur.

## Reprise V6.5.1

Le staging V6.4C du 20 décembre 2026 est observé et conserve la candidate originale. Lire [le contrat de préactivation V6.5.1](PREACTIVATION_OFFLINE_V65.md). L'intégration du producteur et du vérificateur n'est ni une preuve S09 réelle ni une admission ; poursuivre sur main exclusivement après tests, et ne pas modifier le VPS pendant ce jalon.
