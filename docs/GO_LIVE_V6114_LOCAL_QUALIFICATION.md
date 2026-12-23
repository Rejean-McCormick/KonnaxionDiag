# V6.11.4 — qualification locale de la candidate autonome

Complète V6.11.3. La capsule signée, le job de préparation, S13, les inventaires
et les autorités restent ceux du sujet mesuré. Ne pas modifier le code de la
candidate ou assouplir l'Agent/PEP pour faire passer une qualification.

## Distinction laboratoire / application
- Les deux suites Worlds exécutées dans le backend Worlds utilisent les fixtures
  épinglées `backend/seed-data/worlds/demo-alpha` et `demo-beta`.
  La configuration de runtime conserve la racine canonique des universes.
- Le lanceur local étend la configuration ESLint originale avec une seule
  exception de format sur les trois scripts de tests .cjs utilisant require().
  Tous les autres fichiers et règles restent qualifiés. Ce n'est pas un skip
  de N03. Le rapport ESLint utilise la même commande que le contrôle principal.
- Les trois faux positifs CSRF de la candidate ont fait l'objet d'une lecture
  du code exact (Map, en-tête NextResponse et client API avec CSRF).
  Les revues sont liées aux SHA256 des textes normalisés, et, pour le client,
  à celui de api.ts. Toute modification rétablit le scanner habituel.
- N05 teste le build produit par N03 via Next start et le backend local,
  pas le serveur dev Turbopack. Conserver la vérification HTTP de la racine.
  Les logs de démarrage sont locaux et peuvent contenir des détails privés :
  ne partager que les erreurs nécessaires. Si HTTP 500 subsiste, corriger sa
  cause plutôt que considérer un autre endpoint comme équivalent.
- L'archive exclut seulement pytest-temp, pas les résultats. Le cache
  TypeScript généré, non suivi, est archivé hors de la source avant S02.
  Un nouveau répertoire de contrôle est utilisé pour ne pas réutiliser
  les artefacts incomplets du run précédent.
- Arrêter avant N06/N10 si un contrôle fonctionnel précédent échoue.
  Les niveaux qui précèdent un verdict final doivent appartenir à la même
  campagne native. Aucun résultat antérieur n'est recyclé en faux PASS.

## Admission
Après réussite fonctionnelle, maintenance S05 conditionnelle et revue
explicite des WARN autorisés, puis S14, signatures, PEP et activation
native. Les preuves de S13, l'import de capsule et les images déjà
transférées ne sont pas recréés. Une modification applicative réelle
nécessite une nouvelle candidate signée; ces corrections concernent le
diagnostic local et pas l'application déployée.
