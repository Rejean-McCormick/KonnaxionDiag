# Assurance indépendante V6.7 — contrat de GO LIVE

> Historique V6.7. Voir [le guide V6.8](./GO_LIVE_V68_ASSURANCE.md) pour la reprise et le contrat actif.

Le rôle de KonnaxionDiag reste de mesurer, qualifier, corréler et signer; celui du PEP Agent est d'admettre ou refuser la release effectivement mesurée. Ce document s'ajoute aux contrats V6 et V6.5.1. Aucun changement de la définition d'un ReleaseSet complet, de la signature Ed25519 ou des règles des campagnes existantes.

## Deux niveaux

- Standard : les contrôles fonctionnels et sécurité, contrats SEC (y compris les preuves S13 de restauration, S09 de préactivation et S14), ReleaseSet exact et complet, signature, sujet et durée d'autorisation existants restent obligatoires pour le PEP strict.
- Renforcé : `assurance.reinforced.verify_reinforced_authorization` ajoute une exigence après validation cryptographique, jamais à sa place. La campagne doit être `release-all`, verdict PASS, timestamp signé valide, émission dans les 900 dernières secondes; le PEP impose par ailleurs sa propre expiration et l'identité. L'appel Agent utilise également un Security Gate natif sans WARN. Les tests du module ne sont pas une signature ni une qualification.

## Cycle candidat

Manager retourne `awaiting-policy` après construction; l'opérateur configure le draft réellement mesuré conformément au contrat. Après `prepared-not-admitted`, le producteur Agent signe la preuve de préactivation réelle. S09 et le moteur ReleaseSet vérifient cette preuve; employer les composants réels du nouveau sujet, pas les preuves de l'ancienne production. Le verdict final signé est fourni au PEP dans son emplacement protégé. Le Manager reprend ensuite l'activation native, sans reconstruire la capsule.

Le mode renforcé ne permet ni d'inventer une preuve, ni de déroger à une porte, ni d'autoriser à partir d'un résultat de test. Les contrôles existants sont volontairement conservés : aucune classification automatique du risque/diff n'est implémentée en V6.7. Optimiser le temps des campagnes séparément avec des mesures de coût, une invalidation déterministe des preuves et l'approbation du propriétaire.

Main uniquement. Exécuter les tests bilatéraux sur les véritables sources Agent/Diag. Le pack d'intégration ne provisionne pas automatiquement la politique du VPS, ne génère aucun verdict de production et ne publie pas de clé privée. Consulter aussi [ReleaseSet autonome V6](CAPSULE_OFFLINE_RELEASESET_V6.md) et [S09 V6.5.1](PREACTIVATION_OFFLINE_V65.md).
