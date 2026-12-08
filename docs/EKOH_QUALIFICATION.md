# EkoH — qualification fonctionnelle locale

La campagne `ekoh-validation` est disponible dans le lanceur et en CLI :

```powershell
python kdiag.py run ekoh-validation --target C:\mycode\Konnaxion\Konnaxion
```

N00 vérifie les prérequis; N02 appelle le lot Backend (tests unitaires, ownership Worlds, migrations et PostgreSQL jetable); N03 le lot Frontend (sérialisation, i18n, TypeScript); N04 le lot Contracts (payloads frontend validés par Python). Les tests restent dans Konnaxion; le seul point d'entrée est `scripts/Test-EkoH.ps1`. Un échec ou un prérequis absent n'est pas un PASS. La campagne utilise les rapports standards `.konnaxiondiag/current/`; comme les autres campagnes elle remplace le rapport courant. Ne pas lancer simultanément deux campagnes pour le même target.

Cette campagne ne lance ni Git, ni le contrôle d'empreintes de release, ni S14, ni une autorisation signée. Les campagnes historiques, y compris release-all, restent inchangées; les tests EkoH sont accessibles via cette campagne ciblée. Aucun import ESCO réel, aucune migration de base réelle, aucun accès distant. Le conteneur PostgreSQL jetable a un nom unique et le label `koa.diag.ekoh=1`; en cas d'interruption brutale, inspecter `docker ps -a --filter label=koa.diag.ekoh=1` et supprimer uniquement le conteneur de test abandonné explicitement identifié.

## Périmètre consolidé GC4 — 7 décembre 2026

N02 exécute aussi les six scénarios de `konnaxion.ekoh.tests.test_ekoh_http` : vraies sessions Django et `users.User`, middleware Worlds, CSRF, JSON strict, parcours dossier → consentement → Lens → recherche → révocation, frontière Smart Vote, schéma absent sans repli, puis politique physique de clonage (fork/snapshot/restore/rollback, cible sale et FK incompatibles). Les scénarios utilisent une configuration HTTP Django de test ciblée et PostgreSQL jetable, non le serveur déployé. La composition actuelle du point d'entrée est 83 autonomes, 10 SQL catalogue, 22 SQL dossier, 6 HTTP/clonage, 8 contrats frontend et 6 payloads Python (135 contrôles dans ces groupes, pas un compteur final indépendant).

Preuve opérateur : KonnaxionDiag 4.2.5, run `20261208T005331Z-035c6f17` (7 décembre 19:53–19:56 America/Toronto, 8 décembre UTC), N00 PASS 0,5 s, N02 PASS 166,4 s, N03 PASS 34,6 s, N04 PASS 3,2 s. GC3a : 7/7 tests du diagnostic. Le rapport courant peut être remplacé par une nouvelle campagne. Le PASS qualifie la régression locale exécutée, pas une ReleaseSet, une autorisation PEP, un déploiement ou la sécurité globale.

Le navigateur réel, OIDC/MFA/proxy déployés, exports/sauvegardes externes, copies historiques, admission native Kristal et raccordement Konfid restent ouverts. Leur traitement appartient à la qualification globale du produit, pas à un prolongement automatique du chantier C. Les tests restent chez les propriétaires et la campagne les délègue ; ne pas dupliquer les tests ni modifier les campagnes historiques.
