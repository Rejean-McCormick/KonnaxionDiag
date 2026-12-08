# EkoH — qualification fonctionnelle locale

La campagne `ekoh-validation` est disponible dans le lanceur et en CLI :

```powershell
python kdiag.py run ekoh-validation --target C:\mycode\Konnaxion\Konnaxion
```

N00 vérifie les prérequis; N02 appelle le lot Backend (tests unitaires, ownership Worlds, migrations et PostgreSQL jetable); N03 le lot Frontend (sérialisation, i18n, TypeScript); N04 le lot Contracts (payloads frontend validés par Python). Les tests restent dans Konnaxion; le seul point d'entrée est `scripts/Test-EkoH.ps1`. Un échec ou un prérequis absent n'est pas un PASS. La campagne utilise les rapports standards `.konnaxiondiag/current/`; comme les autres campagnes elle remplace le rapport courant. Ne pas lancer simultanément deux campagnes pour le même target.

Cette campagne ne lance ni Git, ni le contrôle d'empreintes de release, ni S14, ni une autorisation signée. Les campagnes historiques, y compris release-all, restent inchangées; les tests EkoH sont accessibles via cette campagne ciblée. Aucun import ESCO réel, aucune migration de base réelle, aucun accès distant. Le conteneur PostgreSQL jetable a un nom unique et le label `koa.diag.ekoh=1`; en cas d'interruption brutale, inspecter `docker ps -a --filter label=koa.diag.ekoh=1` et supprimer uniquement le conteneur de test abandonné explicitement identifié.

Le PASS ne qualifie que la régression locale exécutée. Les parcours HTTP avec middleware réel, le navigateur, les clonages physiques de données privées, l'admission native Kristal et le raccordement Konfid restent ouverts. Les compléter dans le produit propriétaire puis étendre cette campagne.
